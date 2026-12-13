use crate::monitor::app_signatures::{is_known_ai_domain, KNOWN_AI_DOMAINS};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const DNS_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
const CLASH_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const CLASH_ERROR_BACKOFF: Duration = Duration::from_secs(30);
const CLASH_IO_TIMEOUT: Duration = Duration::from_millis(300);
const CLASH_MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct ClashConnMap {
    /// Local ephemeral source port -> resolved real domain (highest accuracy per socket).
    pub by_src_port: HashMap<u16, String>,
    /// TUN Fake-IP (e.g. `198.18.0.42`) -> resolved real domain.
    pub by_fake_ip: HashMap<String, String>,
}

#[derive(Debug, Clone)]
enum ClashEndpoint {
    #[cfg(unix)]
    UnixSocket {
        path: PathBuf,
        secret: Option<String>,
    },
    TcpLoopback {
        addr: SocketAddr,
        secret: Option<String>,
    },
}

#[derive(Default)]
struct ClashCacheState {
    endpoint: Option<Option<ClashEndpoint>>,
    last_refresh: Option<Instant>,
    backoff_until: Option<Instant>,
    map: ClashConnMap,
}

#[derive(Default)]
struct DnsIpCacheState {
    last_refresh: Option<Instant>,
    refreshing: bool,
    extra_domains: HashSet<String>,
    ip_to_domain: HashMap<IpAddr, String>,
}

/// Resolves outbound IP addresses & Clash/mihomo TUN Fake-IPs (`198.18.0.0/15`) to real AI provider domains
/// so unrecognized processes (such as VS Code `Code Helper (Plugin)` extensions) can be detected by destination.
pub struct AiDestinationResolver {
    dns: Arc<RwLock<DnsIpCacheState>>,
    clash: RwLock<ClashCacheState>,
}

impl Default for AiDestinationResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl AiDestinationResolver {
    pub fn new() -> Self {
        Self {
            dns: Arc::new(RwLock::new(DnsIpCacheState::default())),
            clash: RwLock::new(ClashCacheState::default()),
        }
    }

    /// Trigger a non-blocking background refresh of `KNOWN_AI_DOMAINS` + configured provider hosts every 5 minutes.
    pub fn ensure_dns_refreshed(&self, extra_provider_hosts: &[String]) {
        let should_spawn = if let Ok(mut guard) = self.dns.write() {
            let mut new_domain_added = false;
            for h in extra_provider_hosts {
                let clean = h.trim().to_ascii_lowercase();
                if !clean.is_empty()
                    && clean != "localhost"
                    && clean.parse::<IpAddr>().is_err()
                    && guard.extra_domains.insert(clean)
                {
                    new_domain_added = true;
                }
            }

            if guard.refreshing {
                false
            } else if new_domain_added
                || guard
                    .last_refresh
                    .map(|ts| ts.elapsed() >= DNS_REFRESH_INTERVAL)
                    .unwrap_or(true)
            {
                guard.refreshing = true;
                true
            } else {
                false
            }
        } else {
            false
        };

        if !should_spawn {
            return;
        }

        let domains: Vec<String> = {
            let mut set: HashSet<String> = KNOWN_AI_DOMAINS
                .iter()
                .map(|d| (*d).to_string())
                .collect();
            if let Ok(guard) = self.dns.read() {
                for d in &guard.extra_domains {
                    set.insert(d.clone());
                }
            }
            set.into_iter().collect()
        };

        let dns_arc = self.dns.clone();
        let _ = std::thread::Builder::new()
            .name("lucent-ai-dns".to_string())
            .spawn(move || {
                let mut resolved_map: HashMap<IpAddr, String> = HashMap::new();
                for domain in domains {
                    if let Ok(addrs) = (domain.as_str(), 443u16).to_socket_addrs() {
                        for addr in addrs {
                            resolved_map
                                .entry(addr.ip())
                                .or_insert_with(|| domain.clone());
                        }
                    }
                }
                if let Ok(mut guard) = dns_arc.write() {
                    if !resolved_map.is_empty() {
                        guard.ip_to_domain = resolved_map;
                    }
                    guard.last_refresh = Some(Instant::now());
                    guard.refreshing = false;
                }
            });
    }

    /// Look up whether `remote_addr` (`ip:port` or `[ipv6]:port`) maps to a known AI domain via our forward-DNS cache.
    pub fn lookup_known_ip(&self, remote_addr: &str) -> Option<String> {
        let ip = extract_ip(remote_addr)?;
        if ip.is_loopback() {
            return None;
        }
        self.dns
            .read()
            .ok()
            .and_then(|g| g.ip_to_domain.get(&ip).cloned())
    }

    /// Refresh the Clash / mihomo `/connections` Fake-IP map (rate-limited to 2s, with 30s error backoff).
    pub fn refresh_clash_if_needed(&self) {
        let endpoint = {
            let Ok(mut guard) = self.clash.write() else {
                return;
            };
            if let Some(until) = guard.backoff_until {
                if Instant::now() < until {
                    return;
                }
            }
            if let Some(last) = guard.last_refresh {
                if last.elapsed() < CLASH_REFRESH_INTERVAL {
                    return;
                }
            }
            let ep = guard
                .endpoint
                .get_or_insert_with(discover_clash_endpoint)
                .clone();
            match ep {
                Some(ep) => ep,
                None => {
                    guard.backoff_until = Some(Instant::now() + CLASH_ERROR_BACKOFF);
                    return;
                }
            }
        };

        match fetch_clash_connections(&endpoint) {
            Ok(body) => {
                let parsed = parse_clash_connections_json(&body);
                if let Ok(mut guard) = self.clash.write() {
                    guard.map = parsed;
                    guard.last_refresh = Some(Instant::now());
                    guard.backoff_until = None;
                }
            }
            Err(err) => {
                tracing::debug!("Clash/mihomo /connections query skipped/failed: {}", err);
                if let Ok(mut guard) = self.clash.write() {
                    // Re-discover endpoint on next attempt after backoff (e.g. if Clash Verge restarted)
                    guard.endpoint = None;
                    guard.backoff_until = Some(Instant::now() + CLASH_ERROR_BACKOFF);
                }
            }
        }
    }

    /// Resolve a TUN Fake-IP socket (`local_addr`, `remote_addr`) to its real domain via the cached Clash/mihomo map.
    pub fn lookup_clash_host(&self, local_addr: &str, remote_addr: &str) -> Option<String> {
        let guard = self.clash.read().ok()?;
        if let Some(port) = extract_port(local_addr) {
            if let Some(host) = guard.map.by_src_port.get(&port) {
                return Some(host.clone());
            }
        }
        if let Some(ip) = extract_ip(remote_addr) {
            if let Some(host) = guard.map.by_fake_ip.get(&ip.to_string()) {
                return Some(host.clone());
            }
        }
        None
    }

    /// Test helper: inject a deterministic forward-DNS IP->domain entry.
    #[cfg(any(test, debug_assertions))]
    pub fn insert_dns_entry_for_test(&self, ip: IpAddr, domain: &str) {
        if let Ok(mut guard) = self.dns.write() {
            guard.ip_to_domain.insert(ip, domain.to_string());
            guard.last_refresh = Some(Instant::now());
        }
    }

    /// Test helper: inject a parsed Clash/mihomo `/connections` map directly.
    #[cfg(any(test, debug_assertions))]
    pub fn set_clash_map_for_test(&self, map: ClashConnMap) {
        if let Ok(mut guard) = self.clash.write() {
            guard.map = map;
            guard.last_refresh = Some(Instant::now());
            guard.backoff_until = None;
        }
    }
}

/// Returns `true` if `host` matches either the built-in `KNOWN_AI_DOMAINS` list or one of the configured provider hosts.
pub fn is_ai_destination_host(host: &str, extra_provider_hosts: &[String]) -> bool {
    if is_known_ai_domain(host) {
        return true;
    }
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    extra_provider_hosts.iter().any(|p| {
        let pl = p.trim().trim_end_matches('.').to_ascii_lowercase();
        !pl.is_empty() && (clean == pl || clean.ends_with(&format!(".{}", pl)))
    })
}

#[derive(Debug, Deserialize)]
struct ClashConnectionsResponse {
    #[serde(default)]
    connections: Option<Vec<ClashConnectionEntry>>,
}

#[derive(Debug, Deserialize)]
struct ClashConnectionEntry {
    #[serde(default)]
    metadata: Option<ClashConnectionMetadata>,
}

#[derive(Debug, Deserialize)]
struct ClashConnectionMetadata {
    #[serde(rename = "sourcePort", default)]
    source_port: Option<serde_json::Value>,
    #[serde(rename = "destinationIP", default)]
    destination_ip: Option<String>,
    #[serde(default)]
    host: Option<String>,
}

/// Pure deterministic parser for Clash / mihomo `GET /connections` JSON payloads.
pub fn parse_clash_connections_json(raw_json: &str) -> ClashConnMap {
    let mut map = ClashConnMap::default();
    let Ok(resp) = serde_json::from_str::<ClashConnectionsResponse>(raw_json) else {
        return map;
    };
    let Some(conns) = resp.connections else {
        return map;
    };
    for entry in conns {
        let Some(meta) = entry.metadata else {
            continue;
        };
        let Some(host) = meta.host.as_deref().map(str::trim).filter(|h| !h.is_empty()) else {
            continue;
        };
        if let Some(src_port_val) = meta.source_port {
            let port_opt = match src_port_val {
                serde_json::Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
                serde_json::Value::String(s) => s.trim().parse::<u16>().ok(),
                _ => None,
            };
            if let Some(port) = port_opt {
                map.by_src_port.insert(port, host.to_string());
            }
        }
        if let Some(dst_ip) = meta
            .destination_ip
            .as_deref()
            .map(str::trim)
            .filter(|ip| !ip.is_empty())
        {
            map.by_fake_ip.insert(dst_ip.to_string(), host.to_string());
        }
    }
    map
}

fn discover_clash_endpoint() -> Option<ClashEndpoint> {
    let env_secret = std::env::var("LUCENT_CLASH_SECRET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // 1. Explicit environment override
    if let Ok(raw_url) = std::env::var("LUCENT_CLASH_API_URL") {
        let trimmed = raw_url.trim();
        if !trimmed.is_empty() {
            #[cfg(unix)]
            if let Some(sock) = trimmed.strip_prefix("unix://") {
                let p = PathBuf::from(sock);
                if p.exists() {
                    return Some(ClashEndpoint::UnixSocket {
                        path: p,
                        secret: env_secret,
                    });
                }
            }
            if let Some(addr) = parse_loopback_controller_addr(trimmed) {
                return Some(ClashEndpoint::TcpLoopback {
                    addr,
                    secret: env_secret,
                });
            }
        }
    }

    // 2. Inspect well-known Clash Verge Rev / mihomo / Clash config files (strictly read-only, loopback/local unix socket only)
    let mut config_paths = Vec::new();
    if let Some(home) = dirs::home_dir() {
        #[cfg(target_os = "macos")]
        {
            let verge_dir = home
                .join("Library")
                .join("Application Support")
                .join("io.github.clash-verge-rev.clash-verge-rev");
            config_paths.push(verge_dir.join("clash-verge.yaml"));
            config_paths.push(verge_dir.join("config.yaml"));
        }
        config_paths.push(home.join(".config").join("clash-verge").join("clash-verge.yaml"));
        config_paths.push(home.join(".config").join("mihomo").join("config.yaml"));
        config_paths.push(home.join(".config").join("clash").join("config.yaml"));
    }

    for path in config_paths {
        if let Ok(content) = fs::read_to_string(&path) {
            if let Some(ep) = parse_clash_config_endpoint(&content, env_secret.clone()) {
                return Some(ep);
            }
        }
    }

    // 3. Fallback probe on standard local loopback controller ports (9097 for Clash Verge, 9090 for Clash/mihomo)
    for port in [9097u16, 9090u16] {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok() {
            return Some(ClashEndpoint::TcpLoopback {
                addr,
                secret: env_secret,
            });
        }
    }

    None
}

fn parse_clash_config_endpoint(
    yaml_text: &str,
    env_secret: Option<String>,
) -> Option<ClashEndpoint> {
    let mut tcp_ctrl: Option<String> = None;
    let mut unix_ctrl: Option<String> = None;
    let mut file_secret: Option<String> = None;

    for raw_line in yaml_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(val) = line.strip_prefix("external-controller-unix:") {
            let v = unquote_yaml_scalar(val);
            if !v.is_empty() {
                unix_ctrl = Some(v);
            }
        } else if let Some(val) = line.strip_prefix("external-controller:") {
            let v = unquote_yaml_scalar(val);
            if !v.is_empty() {
                tcp_ctrl = Some(v);
            }
        } else if let Some(val) = line.strip_prefix("secret:") {
            let v = unquote_yaml_scalar(val);
            if !v.is_empty() {
                file_secret = Some(v);
            }
        }
    }

    let secret = env_secret.or(file_secret);

    #[cfg(unix)]
    if let Some(sock_str) = unix_ctrl {
        let path = PathBuf::from(sock_str);
        if path.exists() {
            return Some(ClashEndpoint::UnixSocket { path, secret });
        }
    }
    #[cfg(not(unix))]
    let _ = unix_ctrl;

    if let Some(tcp_str) = tcp_ctrl {
        if let Some(addr) = parse_loopback_controller_addr(&tcp_str) {
            return Some(ClashEndpoint::TcpLoopback { addr, secret });
        }
    }

    None
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('"') && trimmed.ends_with('"')))
    {
        trimmed[1..trimmed.len() - 1].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_loopback_controller_addr(raw: &str) -> Option<SocketAddr> {
    let stripped = raw
        .trim()
        .strip_prefix("http://")
        .or_else(|| raw.trim().strip_prefix("https://"))
        .unwrap_or(raw.trim())
        .split('/')
        .next()
        .unwrap_or("")
        .trim();

    if let Ok(sa) = stripped.parse::<SocketAddr>() {
        if sa.ip().is_loopback() {
            return Some(sa);
        }
        return None;
    }
    if let Some(port_str) = stripped.strip_prefix("localhost:") {
        if let Ok(port) = port_str.parse::<u16>() {
            return Some(SocketAddr::from(([127, 0, 0, 1], port)));
        }
    }
    None
}

fn fetch_clash_connections(endpoint: &ClashEndpoint) -> Result<String, String> {
    match endpoint {
        #[cfg(unix)]
        ClashEndpoint::UnixSocket { path, secret } => {
            use std::os::unix::net::UnixStream;
            let mut stream = UnixStream::connect(path)
                .map_err(|e| format!("unix connect {}: {}", path.display(), e))?;
            let _ = stream.set_read_timeout(Some(CLASH_IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(CLASH_IO_TIMEOUT));
            send_and_read_http_json(&mut stream, secret.as_deref())
        }
        ClashEndpoint::TcpLoopback { addr, secret } => {
            let mut stream = TcpStream::connect_timeout(addr, CLASH_IO_TIMEOUT)
                .map_err(|e| format!("tcp connect {}: {}", addr, e))?;
            let _ = stream.set_read_timeout(Some(CLASH_IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(CLASH_IO_TIMEOUT));
            send_and_read_http_json(&mut stream, secret.as_deref())
        }
    }
}

fn send_and_read_http_json<S: Read + Write>(
    stream: &mut S,
    secret: Option<&str>,
) -> Result<String, String> {
    let mut req = String::from(
        "GET /connections HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n",
    );
    if let Some(sec) = secret {
        req.push_str("Authorization: Bearer ");
        req.push_str(sec);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write error: {}", e))?;

    let mut raw = Vec::new();
    stream
        .take(CLASH_MAX_RESPONSE_BYTES as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read error: {}", e))?;

    // Split headers/body and de-chunk on raw bytes; UTF-8 decoding happens last so chunk
    // sizes (byte counts) can never land inside a multi-byte character and panic.
    let header_end = find_subslice(&raw, b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let headers = String::from_utf8_lossy(&raw[..header_end]);
    let body = &raw[header_end + 4..];

    let status_line = headers.lines().next().unwrap_or_default();
    if !status_line.contains(" 200 ") {
        return Err(format!("non-200 status: {}", status_line));
    }

    let body = if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked_body(body)?
    } else {
        body.to_vec()
    };
    Ok(String::from_utf8_lossy(&body).into_owned())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(line_end) = find_subslice(rest, b"\r\n") {
        let size_line =
            std::str::from_utf8(&rest[..line_end]).map_err(|_| "invalid chunk size".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "invalid chunk size".to_string())?;
        if size == 0 {
            break;
        }
        let after_size = &rest[line_end + 2..];
        if after_size.len() < size {
            out.extend_from_slice(after_size);
            break;
        }
        out.extend_from_slice(&after_size[..size]);
        let tail = &after_size[size..];
        rest = tail.strip_prefix(b"\r\n").unwrap_or(tail);
    }
    Ok(out)
}

fn extract_ip(addr: &str) -> Option<IpAddr> {
    let trimmed = addr.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        trimmed.rsplit_once(':')?.0
    };
    host.parse::<IpAddr>().ok()
}

fn extract_port(addr: &str) -> Option<u16> {
    let (_, port_str) = addr.trim().rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_clash_connections_json_extracts_port_and_fake_ip_domains() {
        let sample = r#"{
            "downloadTotal": 12345,
            "uploadTotal": 6789,
            "connections": [
                {
                    "id": "conn-1",
                    "metadata": {
                        "sourcePort": "54321",
                        "destinationIP": "198.18.0.42",
                        "host": "api.anthropic.com"
                    }
                },
                {
                    "id": "conn-2",
                    "metadata": {
                        "sourcePort": 54322,
                        "destinationIP": "198.18.0.99",
                        "host": "api.githubcopilot.com"
                    }
                }
            ]
        }"#;

        let parsed = parse_clash_connections_json(sample);
        assert_eq!(
            parsed.by_src_port.get(&54321).map(String::as_str),
            Some("api.anthropic.com")
        );
        assert_eq!(
            parsed.by_fake_ip.get("198.18.0.42").map(String::as_str),
            Some("api.anthropic.com")
        );
        assert_eq!(
            parsed.by_src_port.get(&54322).map(String::as_str),
            Some("api.githubcopilot.com")
        );
        assert_eq!(
            parsed.by_fake_ip.get("198.18.0.99").map(String::as_str),
            Some("api.githubcopilot.com")
        );
    }

    #[test]
    fn test_parse_clash_config_endpoint_supports_loopback_and_rejects_remote_host() {
        let yaml_loopback = r#"
external-controller: '127.0.0.1:9097'
secret: 'my-secret'
"#;
        match parse_clash_config_endpoint(yaml_loopback, None) {
            Some(ClashEndpoint::TcpLoopback { addr, secret }) => {
                assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], 9097)));
                assert_eq!(secret.as_deref(), Some("my-secret"));
            }
            other => panic!("expected TcpLoopback, got {:?}", other),
        }

        let yaml_remote = "external-controller: '192.168.1.5:9090'\n";
        assert!(parse_clash_config_endpoint(yaml_remote, None).is_none());
    }

    #[test]
    fn test_decode_chunked_body_reassembles_json() {
        let chunked = b"10\r\n{\"connections\":[\r\n2\r\n]}\r\n0\r\n\r\n";
        assert_eq!(
            decode_chunked_body(chunked).unwrap(),
            b"{\"connections\":[]}".to_vec()
        );
    }

    #[test]
    fn test_decode_chunked_body_handles_multibyte_char_split_across_chunks() {
        // "微" (E5 BE AE) split 2 + 1 bytes across chunks used to panic on a &str slice
        // (and abort the whole app in release builds with `panic = "abort"`).
        let chunked = b"2\r\n\xE5\xBE\r\n1\r\n\xAE\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(chunked).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "微");

        // A chunk size pointing into the middle of a character (or past the end) is tolerated.
        let truncated = b"5\r\n\xE5\xBE\r\n";
        assert!(decode_chunked_body(truncated).is_ok());
        assert!(decode_chunked_body(b"zz\r\nabc").is_err());
    }
}
