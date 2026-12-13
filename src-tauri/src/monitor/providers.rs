use crate::monitor::errors::ProviderError;
use crate::monitor::{ProtocolKind, RoutingProvider, UpsertProviderInput, LISTEN_ADDR};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Mutex, RwLock};
use std::time::Duration;
use url::{Host, Url};

const DEFAULT_FALLBACK_START_PORT: u16 = 3425;
const DEFAULT_FALLBACK_END_PORT: u16 = 3435;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedProvider {
    slug: String,
    name: String,
    protocol: ProtocolKind,
    upstream_url: String,
    is_default: bool,
    enabled: bool,
    block_on_secret: bool,
}

/// Multi-provider routing registry persisted at `~/.lucent/providers.json` (0600).
/// Never stores or reads API keys.
pub struct ProviderRegistry {
    providers: RwLock<Vec<RoutingProvider>>,
    listen_addr: RwLock<String>,
    store_path: Option<PathBuf>,
    /// Serializes disk writes; each write re-reads the newest in-memory list under this lock,
    /// so concurrent upserts/deletes can never leave an older snapshot on disk.
    persist_lock: Mutex<()>,
}

impl Default for ProviderRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ProviderRegistry {
    pub fn new() -> Self {
        let store_path = dirs::home_dir().map(|h| h.join(".lucent").join("providers.json"));
        Self::with_store_path(store_path)
    }

    /// Constructor for isolated unit/integration tests without touching user `~/.lucent/`.
    pub fn in_memory() -> Self {
        Self::with_store_path(None)
    }

    fn with_store_path(store_path: Option<PathBuf>) -> Self {
        let initial_listen = LISTEN_ADDR.to_string();
        let mut list = load_persisted(store_path.as_ref()).unwrap_or_else(default_presets);
        apply_local_auto_detection(&mut list, &initial_listen);
        ensure_single_default(&mut list);

        Self {
            providers: RwLock::new(list),
            listen_addr: RwLock::new(initial_listen),
            store_path,
            persist_lock: Mutex::new(()),
        }
    }

    fn current_listen_addr(&self) -> String {
        self.listen_addr
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| LISTEN_ADDR.to_string())
    }

    /// Reconcile provider `local_base_url` values and guard auto-detected upstreams once the actual bound port is known.
    pub fn reconcile_for_listen_addr(&self, actual_listen_addr: &str) {
        if let Ok(mut addr_guard) = self.listen_addr.write() {
            *addr_guard = actual_listen_addr.to_string();
        }

        let preset_defaults: HashMap<String, RoutingProvider> = default_presets()
            .into_iter()
            .map(|p| (p.slug.clone(), p))
            .collect();

        if let Ok(mut guard) = self.providers.write() {
            for p in guard.iter_mut() {
                p.local_base_url = format!("http://{}/p/{}", actual_listen_addr, p.slug);
                if p.auto_detected_source.is_some()
                    && is_self_loop_url(&p.upstream_url, actual_listen_addr)
                {
                    tracing::warn!(
                        "Auto-detected provider '{}' upstream ({}) points to Lucent listen address {}; resetting to safe preset default",
                        p.slug,
                        p.upstream_url,
                        actual_listen_addr
                    );
                    if let Some(preset) = preset_defaults.get(&p.slug) {
                        p.upstream_url = preset.upstream_url.clone();
                        p.name = preset.name.clone();
                    }
                    p.auto_detected_source = None;
                }
            }
        }
    }

    pub fn list(&self) -> Vec<RoutingProvider> {
        self.providers
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn find_by_slug(&self, slug: &str) -> Option<RoutingProvider> {
        let normalized = normalize_slug(slug);
        self.providers
            .read()
            .ok()?
            .iter()
            .find(|p| p.enabled && p.slug == normalized)
            .cloned()
    }

    pub fn default_provider(&self) -> Option<RoutingProvider> {
        let guard = self.providers.read().ok()?;
        guard
            .iter()
            .find(|p| p.enabled && p.is_default)
            .or_else(|| guard.iter().find(|p| p.enabled))
            .cloned()
    }

    pub fn upsert(&self, input: UpsertProviderInput) -> Result<Vec<RoutingProvider>, ProviderError> {
        let slug = normalize_slug(&input.slug);
        if slug.is_empty() {
            return Err(ProviderError::InvalidSlug);
        }
        let upstream = input.upstream_url.trim().trim_end_matches('/').to_string();
        let parsed = Url::parse(&upstream).map_err(|err| ProviderError::InvalidUrl {
            detail: format!("Invalid upstreamUrl '{}': {}", upstream, err),
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(ProviderError::InvalidUrl {
                detail: "upstreamUrl must use http:// or https://".to_string(),
            });
        }
        if parsed.host_str().map(|h| h.is_empty()).unwrap_or(true) {
            return Err(ProviderError::InvalidUrl {
                detail: "upstreamUrl must include a non-empty host".to_string(),
            });
        }

        let current_listen = self.current_listen_addr();
        if is_self_loop_url(&upstream, &current_listen) {
            return Err(ProviderError::SelfLoop {
                listen_addr: current_listen,
                upstream,
            });
        }

        let name = if input.name.trim().is_empty() {
            slug.clone()
        } else {
            input.name.trim().to_string()
        };

        let mut guard = self
            .providers
            .write()
            .map_err(|_| ProviderError::SaveFailed {
                detail: "provider registry lock poisoned".to_string(),
            })?;

        if input.is_default {
            for p in guard.iter_mut() {
                p.is_default = false;
            }
        }

        let local_base_url = format!("http://{}/p/{}", current_listen, slug);

        if let Some(existing) = guard.iter_mut().find(|p| p.slug == slug) {
            existing.name = name;
            existing.protocol = input.protocol;
            existing.upstream_url = upstream;
            existing.local_base_url = local_base_url;
            existing.is_default = input.is_default;
            existing.enabled = true;
            existing.block_on_secret = input.block_on_secret;
        } else {
            guard.push(RoutingProvider {
                id: format!("prov:{}", slug),
                slug: slug.clone(),
                name,
                protocol: input.protocol,
                upstream_url: upstream,
                local_base_url,
                is_default: input.is_default,
                enabled: true,
                block_on_secret: input.block_on_secret,
                auto_detected_source: None,
            });
        }

        ensure_single_default(&mut guard);
        let snapshot = guard.clone();
        drop(guard);

        self.persist();
        Ok(snapshot)
    }

    pub fn delete(&self, slug: &str) -> Vec<RoutingProvider> {
        let normalized = normalize_slug(slug);
        let snapshot = if let Ok(mut guard) = self.providers.write() {
            guard.retain(|p| p.slug != normalized);
            ensure_single_default(&mut guard);
            guard.clone()
        } else {
            Vec::new()
        };
        self.persist();
        snapshot
    }

    pub fn set_default(&self, slug: &str) -> Vec<RoutingProvider> {
        let normalized = normalize_slug(slug);
        let snapshot = if let Ok(mut guard) = self.providers.write() {
            let exists = guard.iter().any(|p| p.slug == normalized);
            if exists {
                for p in guard.iter_mut() {
                    p.is_default = p.slug == normalized;
                }
            }
            ensure_single_default(&mut guard);
            guard.clone()
        } else {
            Vec::new()
        };
        self.persist();
        snapshot
    }

    /// Atomically persist the current provider list to `providers.json` (`0600`).
    /// Failures are logged (the in-memory registry stays authoritative for this session).
    fn persist(&self) {
        let Some(ref path) = self.store_path else {
            return;
        };
        let _persist_guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let persisted: Vec<PersistedProvider> = match self.providers.read() {
            Ok(guard) => guard
                .iter()
                .map(|p| PersistedProvider {
                    slug: p.slug.clone(),
                    name: p.name.clone(),
                    protocol: p.protocol,
                    upstream_url: p.upstream_url.clone(),
                    is_default: p.is_default,
                    enabled: p.enabled,
                    block_on_secret: p.block_on_secret,
                })
                .collect(),
            Err(_) => return,
        };

        let result = serde_json::to_vec_pretty(&persisted)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
            .and_then(|json| crate::monitor::secure_fs::atomic_write_0600(path, &json));
        if let Err(err) = result {
            tracing::warn!(
                "Failed to persist provider registry to {}: {}",
                path.display(),
                err
            );
        }
    }
}

fn load_persisted(path: Option<&PathBuf>) -> Option<Vec<RoutingProvider>> {
    let path = path?;
    if !path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let items: Vec<PersistedProvider> = serde_json::from_str(&raw).ok()?;
    if items.is_empty() {
        return None;
    }
    Some(
        items
            .into_iter()
            .map(|p| {
                let slug = normalize_slug(&p.slug);
                RoutingProvider {
                    id: format!("prov:{}", slug),
                    local_base_url: format!("http://{}/p/{}", LISTEN_ADDR, slug),
                    slug,
                    name: p.name,
                    protocol: p.protocol,
                    upstream_url: p.upstream_url.trim_end_matches('/').to_string(),
                    is_default: p.is_default,
                    enabled: p.enabled,
                    block_on_secret: p.block_on_secret,
                    auto_detected_source: None,
                }
            })
            .collect(),
    )
}

fn default_presets() -> Vec<RoutingProvider> {
    let entries = [
        (
            "anthropic",
            "Anthropic Official",
            ProtocolKind::Anthropic,
            "https://api.anthropic.com",
            true,
        ),
        (
            "openai",
            "OpenAI Official",
            ProtocolKind::Openai,
            "https://api.openai.com",
            false,
        ),
        (
            "openrouter",
            "OpenRouter",
            ProtocolKind::Openai,
            "https://openrouter.ai/api",
            false,
        ),
        (
            "deepseek",
            "DeepSeek",
            ProtocolKind::Openai,
            "https://api.deepseek.com",
            false,
        ),
        (
            "ollama",
            "Ollama Local",
            ProtocolKind::Ollama,
            "http://127.0.0.1:11434",
            false,
        ),
    ];

    entries
        .into_iter()
        .map(|(slug, name, protocol, upstream, is_default)| RoutingProvider {
            id: format!("prov:{}", slug),
            slug: slug.to_string(),
            name: name.to_string(),
            protocol,
            upstream_url: upstream.to_string(),
            local_base_url: format!("http://{}/p/{}", LISTEN_ADDR, slug),
            is_default,
            enabled: true,
            block_on_secret: false,
            auto_detected_source: None,
        })
        .collect()
}

/// Real local environment / config / port auto-detection (strictly read-only, zero API keys read).
fn apply_local_auto_detection(providers: &mut [RoutingProvider], listen_addr: &str) {
    // 1. Check standard base URL env vars
    let env_checks = [
        ("ANTHROPIC_BASE_URL", "anthropic", ProtocolKind::Anthropic),
        ("OPENAI_BASE_URL", "openai", ProtocolKind::Openai),
        ("DEEPSEEK_BASE_URL", "deepseek", ProtocolKind::Openai),
        ("OPENROUTER_BASE_URL", "openrouter", ProtocolKind::Openai),
        ("OLLAMA_HOST", "ollama", ProtocolKind::Ollama),
    ];

    for (var_name, target_slug, _proto) in env_checks {
        if let Ok(val) = std::env::var(var_name) {
            let trimmed = val.trim().trim_end_matches('/');
            if !trimmed.is_empty()
                && !is_likely_lucent_self_url(
                    trimmed,
                    listen_addr,
                    DEFAULT_FALLBACK_START_PORT,
                    DEFAULT_FALLBACK_END_PORT,
                )
            {
                if let Some(p) = providers.iter_mut().find(|p| p.slug == target_slug) {
                    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                        p.upstream_url = trimmed.to_string();
                        update_detected_provider_label(p, trimmed);
                    }
                    p.auto_detected_source = Some(format!("ENV: {}", var_name));
                }
            }
        }
    }

    // 2. Read-only check of ~/.claude/settings.json for custom ANTHROPIC_BASE_URL (never reads tokens/keys)
    if let Some(home) = dirs::home_dir() {
        let claude_settings = home.join(".claude").join("settings.json");
        if claude_settings.is_file() {
            if let Ok(raw) = fs::read_to_string(&claude_settings) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    let base_url = val
                        .get("env")
                        .and_then(|e| e.get("ANTHROPIC_BASE_URL"))
                        .and_then(|v| v.as_str())
                        .or_else(|| val.get("ANTHROPIC_BASE_URL").and_then(|v| v.as_str()));
                    if let Some(url) = base_url {
                        let clean = url.trim().trim_end_matches('/');
                        if (clean.starts_with("http://") || clean.starts_with("https://"))
                            && !is_likely_lucent_self_url(
                                clean,
                                listen_addr,
                                DEFAULT_FALLBACK_START_PORT,
                                DEFAULT_FALLBACK_END_PORT,
                            )
                        {
                            if let Some(p) = providers.iter_mut().find(|p| p.slug == "anthropic") {
                                p.upstream_url = clean.to_string();
                                update_detected_provider_label(p, clean);
                                p.auto_detected_source =
                                    Some("~/.claude/settings.json".to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Probe local Ollama port 127.0.0.1:11434
    if let Ok(addr) = "127.0.0.1:11434".parse::<SocketAddr>() {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok() {
            if let Some(p) = providers.iter_mut().find(|p| p.slug == "ollama") {
                p.auto_detected_source = Some("Local Port 11434".to_string());
            }
        }
    }
}

fn is_loopback_or_self_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(v4)) => v4.is_loopback() || v4.is_unspecified(),
        Some(Host::Ipv6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.is_loopback() || v4.is_unspecified())
                    .unwrap_or(false)
        }
        Some(Host::Domain(domain)) => {
            let d = domain.trim_end_matches('.').to_ascii_lowercase();
            d == "localhost"
                || d.ends_with(".localhost")
                || d == "host.docker.internal"
                || d == "host.containers.internal"
        }
        None => false,
    }
}

fn extract_listen_port(listen_addr: &str) -> Option<u16> {
    let (_, port_str) = listen_addr.trim().rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

/// Returns `true` if `raw_url` points to a loopback/self host (`127.0.0.0/8`, `localhost`, `::1`,
/// unspecified bind address, `host.docker.internal`, case-insensitive) AND its effective port matches `listen_addr`.
pub fn is_self_loop_url(raw_url: &str, listen_addr: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    let Some(listen_port) = extract_listen_port(listen_addr) else {
        return false;
    };
    is_loopback_or_self_host(&parsed) && parsed.port_or_known_default() == Some(listen_port)
}

/// Returns `true` if `raw_url` is a direct self-loop to `listen_addr` OR points to a loopback/self host
/// on Lucent's fallback port range (`fallback_start..=fallback_end`) with a `/p/` provider prefix.
pub fn is_likely_lucent_self_url(
    raw_url: &str,
    listen_addr: &str,
    fallback_start: u16,
    fallback_end: u16,
) -> bool {
    if is_self_loop_url(raw_url, listen_addr) {
        return true;
    }
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    if !is_loopback_or_self_host(&parsed) {
        return false;
    }
    let Some(port) = parsed.port_or_known_default() else {
        return false;
    };
    (fallback_start..=fallback_end).contains(&port) && parsed.path().starts_with("/p/")
}

fn ensure_single_default(providers: &mut [RoutingProvider]) {
    let mut found_default = false;
    for p in providers.iter_mut() {
        if p.is_default && p.enabled {
            if !found_default {
                found_default = true;
            } else {
                p.is_default = false;
            }
        }
    }
    if !found_default {
        if let Some(first) = providers.iter_mut().find(|p| p.enabled) {
            first.is_default = true;
        }
    }
}

pub fn normalize_slug(raw: &str) -> String {
    raw.trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect()
}

/// Update preset provider display label when auto-detected URL points to a third-party host.
pub fn update_detected_provider_label(provider: &mut RoutingProvider, url: &str) {
    let host = extract_host_from_url(url);
    if host.is_empty() {
        return;
    }
    match provider.slug.as_str() {
        "anthropic" if host != "api.anthropic.com" => {
            provider.name = format!("Anthropic API ({})", host);
        }
        "openai" if host != "api.openai.com" => {
            provider.name = format!("OpenAI API ({})", host);
        }
        _ => {}
    }
}

/// Extract `host[:port]` from an upstream URL for socket matching / UI subtitle.
pub fn extract_host_from_url(url: &str) -> String {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    without_scheme
        .split('/')
        .next()
        .unwrap_or(without_scheme)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_self_loop_and_likely_lucent_url_detection() {
        let listen = "127.0.0.1:3425";
        assert!(is_self_loop_url("http://127.0.0.1:3425/p/anthropic", listen));
        assert!(is_self_loop_url("http://127.0.0.2:3425/v1", listen));
        assert!(is_self_loop_url("http://LOCALHOST:3425/p/openai", listen));
        assert!(is_self_loop_url("http://[::1]:3425/v1", listen));
        assert!(is_self_loop_url(
            &format!("http://{}:3425/v1", Ipv4Addr::UNSPECIFIED),
            listen
        ));
        assert!(is_self_loop_url(
            "http://HOST.DOCKER.INTERNAL:3425/p/deepseek",
            listen
        ));

        // Different local ports (e.g., Ollama :11434) are NOT self-loops
        assert!(!is_self_loop_url("http://127.0.0.1:11434", listen));
        assert!(!is_self_loop_url("https://api.anthropic.com", listen));

        // Fallback port with /p/ path is detected as likely Lucent self URL
        assert!(is_likely_lucent_self_url(
            "http://localhost:3428/p/anthropic",
            listen,
            3425,
            3435
        ));
        // Non-/p/ service on another port in fallback range is not flagged
        assert!(!is_likely_lucent_self_url(
            "http://127.0.0.1:3428/v1/chat",
            listen,
            3425,
            3435
        ));
    }

    #[test]
    fn test_upsert_validation_and_reconcile_dynamic_listen_addr() {
        let reg = ProviderRegistry::in_memory();
        reg.reconcile_for_listen_addr("127.0.0.1:3429");

        // Self-loop on reconciled port must be rejected
        let err = reg
            .upsert(UpsertProviderInput {
                slug: "bad-loop".to_string(),
                name: "Bad Loop".to_string(),
                protocol: ProtocolKind::Openai,
                upstream_url: "http://localhost:3429/p/openai".to_string(),
                is_default: false,
                block_on_secret: false,
            })
            .expect_err("self-loop upsert must fail");
        assert!(
            matches!(err, ProviderError::SelfLoop { .. }),
            "expected SelfLoop, got {:?}",
            err
        );

        // Invalid URL scheme or missing host must be rejected
        assert!(reg
            .upsert(UpsertProviderInput {
                slug: "bad-scheme".to_string(),
                name: "Bad".to_string(),
                protocol: ProtocolKind::Custom,
                upstream_url: "ftp://example.com".to_string(),
                is_default: false,
                block_on_secret: false,
            })
            .is_err());

        // Valid upsert uses reconciled listen_addr for local_base_url
        let list = reg
            .upsert(UpsertProviderInput {
                slug: "my-local".to_string(),
                name: "My Local".to_string(),
                protocol: ProtocolKind::Openai,
                upstream_url: "http://127.0.0.1:11434".to_string(),
                is_default: false,
                block_on_secret: false,
            })
            .expect("valid upsert");
        let added = list.iter().find(|p| p.slug == "my-local").unwrap();
        assert_eq!(added.local_base_url, "http://127.0.0.1:3429/p/my-local");

        // Simulate auto-detected provider pointing to dynamic bound port :3431 -> reconcile resets it
        {
            let mut guard = reg.providers.write().unwrap();
            let anth = guard.iter_mut().find(|p| p.slug == "anthropic").unwrap();
            anth.upstream_url = "http://localhost:3431/v1".to_string();
            anth.name = "Anthropic API (localhost:3431)".to_string();
            anth.auto_detected_source = Some("ENV: ANTHROPIC_BASE_URL".to_string());
        }
        reg.reconcile_for_listen_addr("127.0.0.1:3431");
        let anth = reg.find_by_slug("anthropic").unwrap();
        assert_eq!(anth.upstream_url, "https://api.anthropic.com");
        assert_eq!(anth.auto_detected_source, None);
        assert_eq!(anth.local_base_url, "http://127.0.0.1:3431/p/anthropic");
    }
}
