use crate::monitor::{ProtocolKind, RoutingProvider, UpsertProviderInput, LISTEN_ADDR};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::RwLock;
use std::time::Duration;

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
    store_path: Option<PathBuf>,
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
        let mut list = load_persisted(store_path.as_ref()).unwrap_or_else(default_presets);
        apply_local_auto_detection(&mut list);
        ensure_single_default(&mut list);

        Self {
            providers: RwLock::new(list),
            store_path,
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

    pub fn upsert(&self, input: UpsertProviderInput) -> Result<Vec<RoutingProvider>, String> {
        let slug = normalize_slug(&input.slug);
        if slug.is_empty() {
            return Err("Provider slug cannot be empty".to_string());
        }
        let upstream = input.upstream_url.trim().trim_end_matches('/').to_string();
        if !(upstream.starts_with("http://") || upstream.starts_with("https://")) {
            return Err("upstreamUrl must start with http:// or https://".to_string());
        }
        let name = if input.name.trim().is_empty() {
            slug.clone()
        } else {
            input.name.trim().to_string()
        };

        let mut guard = self
            .providers
            .write()
            .map_err(|_| "provider registry lock poisoned".to_string())?;

        if input.is_default {
            for p in guard.iter_mut() {
                p.is_default = false;
            }
        }

        let local_base_url = format!("http://{}/p/{}", LISTEN_ADDR, slug);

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

        self.persist(&snapshot);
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
        self.persist(&snapshot);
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
        self.persist(&snapshot);
        snapshot
    }

    fn persist(&self, list: &[RoutingProvider]) {
        let Some(ref path) = self.store_path else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let persisted: Vec<PersistedProvider> = list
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
            .collect();

        if let Ok(json) = serde_json::to_string_pretty(&persisted) {
            if fs::write(path, json).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
                }
            }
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
fn apply_local_auto_detection(providers: &mut Vec<RoutingProvider>) {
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
            if !trimmed.is_empty() && !trimmed.contains(LISTEN_ADDR) {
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
                            && !clean.contains(LISTEN_ADDR)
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
