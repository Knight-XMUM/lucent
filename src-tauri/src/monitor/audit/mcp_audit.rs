use super::{
    legacy_finding_id, stable_finding_id, AuditFinding, AuditFindingCategory, AuditSeverity,
    AuditSourceKind,
};
use crate::monitor::now_ms;
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use url::{Host, Url};

#[derive(Debug, Clone, Default)]
pub struct McpAuditTargets {
    pub claude_config_path: Option<PathBuf>,
    pub cursor_config_path: Option<PathBuf>,
    pub workspace_paths: Vec<PathBuf>,
    /// Optional explicit home dir override (used for root/home mount checks in tests).
    pub home_dir_override: Option<PathBuf>,
}

impl McpAuditTargets {
    pub fn system_defaults(workspace_paths: Option<Vec<String>>) -> Self {
        let home = dirs::home_dir();
        let ws = workspace_paths
            .unwrap_or_default()
            .into_iter()
            .map(|p| PathBuf::from(p.trim()))
            .filter(|p| !p.as_os_str().is_empty())
            .collect();

        Self {
            claude_config_path: home.as_ref().map(|h| h.join(".claude.json")),
            cursor_config_path: home.as_ref().map(|h| h.join(".cursor").join("mcp.json")),
            workspace_paths: ws,
            home_dir_override: home,
        }
    }
}

#[derive(Debug, Default)]
pub struct McpAuditResult {
    pub findings: Vec<AuditFinding>,
    pub scanned_files: usize,
}

static RE_EXACT_SEMVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
        .expect("valid semver regex")
});

static RE_PYPI_PINNED_VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d+\.\d+(?:\.\d+)*(?:(?:a|b|rc|post|dev)\d*)?(?:\+[0-9A-Za-z.-]+)?$")
        .expect("valid pep440 pin regex")
});

const RECOGNIZED_NPM_SCOPES: &[&str] = &[
    "@modelcontextprotocol/",
    "@anthropic-ai/",
    "@openai/",
    "@github/",
    "@google/",
    "@googleapis/",
    "@aws/",
    "@aws-sdk/",
    "@azure/",
    "@cloudflare/",
    "@vercel/",
    "@supabase/",
    "@stripe/",
    "@sentry/",
    "@linear/",
    "@notionhq/",
    "@figma/",
    "@playwright/",
    "@puppeteer/",
    "@browserbasehq/",
    "@docker/",
    "@kubernetes/",
    "@hashicorp/",
    "@datadog/",
    "@grafana/",
    "@elastic/",
    "@mongodb/",
    "@redis/",
    "@neon/",
    "@prisma/",
    "@upstash/",
    "@firecrawl/",
    "@tavily/",
    "@context7/",
    "@atlassian/",
    "@slack/",
    "@twilio/",
    "@shopify/",
    "@asana/",
    "@jetbrains/",
];

const RECOGNIZED_PYPI_PREFIXES: &[&str] = &["mcp-server-", "awslabs."];
const RECOGNIZED_PYPI_EXACT: &[&str] = &["mcp", "fastmcp"];

const RECOGNIZED_REMOTE_HOSTS: &[&str] = &[
    "mcp.github.com",
    "api.githubcopilot.com",
    "mcp.linear.app",
    "mcp.notion.com",
    "mcp.figma.com",
    "mcp.sentry.dev",
    "mcp.stripe.com",
    "mcp.cloudflare.com",
    "mcp.vercel.com",
    "mcp.supabase.com",
    "mcp.anthropic.com",
    "mcp.openai.com",
    "mcp.atlassian.com",
    "mcp.context7.com",
];

const DANGEROUS_BROAD_FLAGS: &[&str] = &[
    "--allow-all",
    "--unsafe",
    "--dangerously-skip-permissions",
    "--no-sandbox",
    "--disable-sandbox",
    "--privileged",
    "--allow-write-all",
    "--trust-all",
    "--yolo",
];

/// Read-only audit of Claude, workspace `.mcp.json`, and Cursor MCP configurations.
pub fn audit_mcp_configs(targets: &McpAuditTargets) -> McpAuditResult {
    let mut result = McpAuditResult::default();
    let detected_at_ms = now_ms();
    let home_dir = targets.home_dir_override.clone().or_else(dirs::home_dir);

    let mut discovered_project_dirs: Vec<PathBuf> = targets.workspace_paths.clone();

    // 1. Inspect ~/.claude.json (top-level mcpServers + projects.<path>.mcpServers)
    if let Some(ref claude_path) = targets.claude_config_path {
        if claude_path.is_file() {
            if let Ok(raw) = fs::read_to_string(claude_path) {
                result.scanned_files += 1;
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    let file_path = claude_path.to_string_lossy().to_string();
                    if let Some(servers) = val.get("mcpServers").and_then(Value::as_object) {
                        for (server_name, cfg) in servers {
                            let line_no = find_key_line(&raw, server_name, None);
                            audit_server_entry(
                                server_name,
                                cfg,
                                AuditSourceKind::ClaudeMcpConfig,
                                &file_path,
                                line_no,
                                &format!("mcp_server:{}", server_name),
                                home_dir.as_deref(),
                                detected_at_ms,
                                &mut result.findings,
                            );
                        }
                    }

                    if let Some(projects) = val.get("projects").and_then(Value::as_object) {
                        for (project_path, project_cfg) in projects {
                            let trimmed_proj = project_path.trim();
                            if !trimmed_proj.is_empty() {
                                discovered_project_dirs.push(PathBuf::from(trimmed_proj));
                            }
                            if let Some(servers) =
                                project_cfg.get("mcpServers").and_then(Value::as_object)
                            {
                                for (server_name, cfg) in servers {
                                    let line_no =
                                        find_key_line(&raw, server_name, Some(project_path));
                                    audit_server_entry(
                                        server_name,
                                        cfg,
                                        AuditSourceKind::ClaudeMcpConfig,
                                        &file_path,
                                        line_no,
                                        &format!("project_mcp_server:{}", server_name),
                                        home_dir.as_deref(),
                                        detected_at_ms,
                                        &mut result.findings,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Inspect workspace `.mcp.json` files (from workspace_paths + projects found in ~/.claude.json)
    let mut visited_project_files: HashSet<PathBuf> = HashSet::new();
    for candidate in discovered_project_dirs {
        let mcp_file = if candidate
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n == ".mcp.json")
            .unwrap_or(false)
        {
            candidate
        } else {
            candidate.join(".mcp.json")
        };

        if !mcp_file.is_file() {
            continue;
        }
        let dedup_key = fs::canonicalize(&mcp_file).unwrap_or_else(|_| mcp_file.clone());
        if !visited_project_files.insert(dedup_key) {
            continue;
        }

        if let Ok(raw) = fs::read_to_string(&mcp_file) {
            result.scanned_files += 1;
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                let file_path = mcp_file.to_string_lossy().to_string();
                audit_mcp_servers_map(
                    &val,
                    &raw,
                    AuditSourceKind::ProjectMcpConfig,
                    &file_path,
                    home_dir.as_deref(),
                    detected_at_ms,
                    &mut result.findings,
                );
            }
        }
    }

    // 3. Inspect ~/.cursor/mcp.json
    if let Some(ref cursor_path) = targets.cursor_config_path {
        if cursor_path.is_file() {
            if let Ok(raw) = fs::read_to_string(cursor_path) {
                result.scanned_files += 1;
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    let file_path = cursor_path.to_string_lossy().to_string();
                    audit_mcp_servers_map(
                        &val,
                        &raw,
                        AuditSourceKind::CursorMcpConfig,
                        &file_path,
                        home_dir.as_deref(),
                        detected_at_ms,
                        &mut result.findings,
                    );
                }
            }
        }
    }

    result
}

fn audit_mcp_servers_map(
    root: &Value,
    raw_json: &str,
    source_kind: AuditSourceKind,
    file_path: &str,
    home_dir: Option<&Path>,
    detected_at_ms: u64,
    out_findings: &mut Vec<AuditFinding>,
) {
    let servers = root
        .get("mcpServers")
        .and_then(Value::as_object)
        .or_else(|| root.get("servers").and_then(Value::as_object));
    let Some(servers) = servers else {
        return;
    };

    for (server_name, cfg) in servers {
        let line_no = find_key_line(raw_json, server_name, None);
        audit_server_entry(
            server_name,
            cfg,
            source_kind,
            file_path,
            line_no,
            &format!("mcp_server:{}", server_name),
            home_dir,
            detected_at_ms,
            out_findings,
        );
    }
}

fn find_key_line(raw_json: &str, key: &str, scope_anchor: Option<&str>) -> usize {
    let needle = format!("\"{}\"", key);
    let start_offset = scope_anchor
        .and_then(|anchor| raw_json.find(&format!("\"{}\"", anchor)))
        .unwrap_or(0);

    let search_slice = &raw_json[start_offset..];
    let mut offset = 0usize;
    while let Some(rel_idx) = search_slice[offset..].find(&needle) {
        let match_end = offset + rel_idx + needle.len();
        let after = search_slice[match_end..].trim_start();
        if after.starts_with(':') {
            let abs_pos = start_offset + offset + rel_idx;
            return raw_json[..abs_pos].bytes().filter(|&b| b == b'\n').count() + 1;
        }
        offset = match_end;
    }

    if scope_anchor.is_some() {
        return find_key_line(raw_json, key, None);
    }
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PackageRunner {
    Npm,
    Uvx,
}

#[derive(Debug, Clone)]
struct ExtractedPackage {
    runner: PackageRunner,
    runner_label: &'static str,
    spec: String,
}

fn command_basename(cmd: &str) -> String {
    Path::new(cmd.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cmd.trim())
        .to_ascii_lowercase()
}

/// Unwraps leading `env KEY=VAL ...` wrapper if present.
fn unwrap_env_prefix<'a>(command: &'a str, args: &'a [String]) -> (String, &'a [String]) {
    let base = command_basename(command);
    if base != "env" {
        return (command.trim().to_string(), args);
    }
    let mut idx = 0usize;
    while idx < args.len() {
        let a = args[idx].trim();
        if a.starts_with('-') || a.contains('=') {
            idx += 1;
        } else {
            return (a.to_string(), &args[idx + 1..]);
        }
    }
    (command.trim().to_string(), args)
}

fn extract_runner_packages(command: &str, args: &[String]) -> Vec<ExtractedPackage> {
    let base = command_basename(command);
    let mut pkgs = Vec::new();

    match base.as_str() {
        "npx" | "pnpx" | "bunx" => {
            let runner_label = match base.as_str() {
                "pnpx" => "pnpx",
                "bunx" => "bunx",
                _ => "npx",
            };
            extract_npm_exec_packages(runner_label, args, &mut pkgs);
        }
        "npm" if args.first().map(|s| s.as_str()) == Some("exec") => {
            extract_npm_exec_packages("npm exec", &args[1..], &mut pkgs);
        }
        "uvx" => {
            extract_uvx_packages("uvx", args, &mut pkgs);
        }
        "uv" if args.len() >= 2 && args[0] == "tool" && args[1] == "run" => {
            extract_uvx_packages("uv tool run", &args[2..], &mut pkgs);
        }
        _ => {}
    }

    pkgs
}

fn extract_npm_exec_packages(
    runner_label: &'static str,
    args: &[String],
    out: &mut Vec<ExtractedPackage>,
) {
    let mut i = 0usize;
    let mut explicit_pkg = false;
    while i < args.len() {
        let arg = args[i].trim();
        if arg == "--" {
            break;
        }
        if arg == "-p" || arg == "--package" {
            if let Some(pkg) = args.get(i + 1) {
                out.push(ExtractedPackage {
                    runner: PackageRunner::Npm,
                    runner_label,
                    spec: pkg.trim().to_string(),
                });
                explicit_pkg = true;
            }
            i += 2;
            continue;
        }
        if let Some(pkg) = arg.strip_prefix("--package=") {
            if !pkg.trim().is_empty() {
                out.push(ExtractedPackage {
                    runner: PackageRunner::Npm,
                    runner_label,
                    spec: pkg.trim().to_string(),
                });
                explicit_pkg = true;
            }
            i += 1;
            continue;
        }
        if matches!(
            arg,
            "-c" | "--call" | "--cache" | "--registry" | "--node-options" | "--userconfig"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if !explicit_pkg {
            out.push(ExtractedPackage {
                runner: PackageRunner::Npm,
                runner_label,
                spec: arg.to_string(),
            });
        }
        break;
    }
}

fn extract_uvx_packages(
    runner_label: &'static str,
    args: &[String],
    out: &mut Vec<ExtractedPackage>,
) {
    let mut i = 0usize;
    let mut saw_from = false;
    while i < args.len() {
        let arg = args[i].trim();
        if arg == "--" {
            break;
        }
        if arg == "--from" || arg == "--with" {
            if let Some(pkg) = args.get(i + 1) {
                out.push(ExtractedPackage {
                    runner: PackageRunner::Uvx,
                    runner_label,
                    spec: pkg.trim().to_string(),
                });
                if arg == "--from" {
                    saw_from = true;
                }
            }
            i += 2;
            continue;
        }
        if let Some(pkg) = arg
            .strip_prefix("--from=")
            .or_else(|| arg.strip_prefix("--with="))
        {
            if !pkg.trim().is_empty() {
                out.push(ExtractedPackage {
                    runner: PackageRunner::Uvx,
                    runner_label,
                    spec: pkg.trim().to_string(),
                });
                if arg.starts_with("--from=") {
                    saw_from = true;
                }
            }
            i += 1;
            continue;
        }
        if matches!(
            arg,
            "-p" | "--python" | "--index-url" | "--extra-index-url" | "-c" | "--constraints"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if !saw_from {
            out.push(ExtractedPackage {
                runner: PackageRunner::Uvx,
                runner_label,
                spec: arg.to_string(),
            });
        }
        break;
    }
}

/// Splits an npm package specifier into `(package_name, Option<version_tag>)`.
fn split_npm_spec(spec: &str) -> (&str, Option<&str>) {
    let trimmed = spec.trim();
    if let Some(rest) = trimmed.strip_prefix('@') {
        if let Some(at_idx) = rest.find('@') {
            let split_at = 1 + at_idx;
            return (&trimmed[..split_at], Some(&trimmed[split_at + 1..]));
        }
        return (trimmed, None);
    }
    if let Some(at_idx) = trimmed.find('@') {
        (&trimmed[..at_idx], Some(&trimmed[at_idx + 1..]))
    } else {
        (trimmed, None)
    }
}

fn is_pinned_npm_spec(spec: &str) -> bool {
    let (_, version) = split_npm_spec(spec);
    let Some(ver) = version else {
        return false;
    };
    let lower = ver.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "" | "latest" | "next" | "canary" | "beta" | "alpha" | "rc" | "nightly" | "*"
    ) {
        return false;
    }
    RE_EXACT_SEMVER.is_match(ver)
}

fn is_pinned_uvx_spec(spec: &str) -> bool {
    let trimmed = spec.trim();
    if let Some((_, ver)) = trimmed.split_once("==") {
        let clean = ver.trim();
        let lower = clean.to_ascii_lowercase();
        if matches!(lower.as_str(), "" | "latest" | "next" | "*") {
            return false;
        }
        return RE_PYPI_PINNED_VERSION.is_match(clean);
    }
    // `uvx pkg@1.2.3` is also accepted by uvx; reject @latest/@next
    if !trimmed.contains("://") {
        if let Some((_, ver)) = trimmed.rsplit_once('@') {
            let clean = ver.trim();
            let lower = clean.to_ascii_lowercase();
            if matches!(lower.as_str(), "" | "latest" | "next" | "*") {
                return false;
            }
            return RE_PYPI_PINNED_VERSION.is_match(clean);
        }
    }
    false
}

fn is_recognized_package(pkg: &ExtractedPackage) -> bool {
    let spec = pkg.spec.trim();
    let lower = spec.to_ascii_lowercase();

    // Direct URL or git source: only trust official repositories.
    if lower.contains("://") || lower.starts_with("github:") {
        return lower.contains("github.com/modelcontextprotocol/")
            || lower.contains("github.com/anthropics/")
            || lower.contains("github.com/openai/");
    }

    match pkg.runner {
        PackageRunner::Npm => {
            let (name, _) = split_npm_spec(spec);
            let name_lower = name.to_ascii_lowercase();
            RECOGNIZED_NPM_SCOPES
                .iter()
                .any(|scope| name_lower.starts_with(scope))
        }
        PackageRunner::Uvx => {
            let name = spec
                .split(['=', '@', '>', '<', '~', '!', '['])
                .next()
                .unwrap_or(spec)
                .trim()
                .to_ascii_lowercase();
            RECOGNIZED_PYPI_EXACT.contains(&name.as_str())
                || RECOGNIZED_PYPI_PREFIXES
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
        }
    }
}

fn detect_shell_exec(command: &str, args: &[String]) -> Option<String> {
    let base = command_basename(command);
    if base == "eval" {
        return Some("eval <redacted>".to_string());
    }
    if matches!(base.as_str(), "bash" | "sh" | "zsh" | "fish" | "ksh" | "dash")
        && args
            .iter()
            .any(|a| a == "-c" || a == "-lc" || a == "-ic" || a == "--command")
    {
        return Some(format!("{} -c <redacted>", base));
    }
    if matches!(base.as_str(), "cmd" | "cmd.exe")
        && args.iter().any(|a| a.eq_ignore_ascii_case("/c"))
    {
        return Some(format!("{} /c <redacted>", base));
    }
    if matches!(base.as_str(), "powershell" | "powershell.exe" | "pwsh")
        && args.iter().any(|a| {
            let l = a.to_ascii_lowercase();
            l == "-c" || l == "-command" || l == "-enc" || l == "-encodedcommand"
        })
    {
        return Some(format!("{} -Command <redacted>", base));
    }
    if matches!(base.as_str(), "python" | "python3" | "ruby" | "perl")
        && args.iter().any(|a| a == "-c" || a == "-e")
    {
        return Some(format!("{} -c <redacted>", base));
    }
    if base == "node" && args.iter().any(|a| a == "-e" || a == "--eval") {
        return Some("node -e <redacted>".to_string());
    }
    if args.iter().any(|a| a.trim() == "eval") {
        return Some(format!("{} eval <redacted>", base));
    }
    None
}

fn is_broad_filesystem_mount(arg: &str, home_dir: Option<&Path>) -> Option<String> {
    let raw = arg.trim();
    // Support `--root=/`, `--dir=$HOME`, etc.
    let candidate = if let Some(idx) = raw.find('=') {
        if raw.starts_with('-') {
            raw[idx + 1..].trim()
        } else {
            return None;
        }
    } else {
        raw
    };

    if candidate.contains("://") {
        return None;
    }

    match candidate {
        "/" | "/*" => return Some("/".to_string()),
        "~" | "~/" | "$HOME" | "${HOME}" | "$HOME/" | "${HOME}/" => {
            return Some(candidate.to_string());
        }
        _ => {}
    }

    if let Some(home) = home_dir {
        let home_str = home.to_string_lossy();
        let home_trimmed = home_str.trim_end_matches('/');
        let cand_trimmed = candidate.trim_end_matches('/');
        if !home_trimmed.is_empty() && cand_trimmed == home_trimmed {
            return Some("$HOME".to_string());
        }
    }

    None
}

fn is_temp_or_downloads_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains("://") || trimmed.starts_with('-') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase().replace('\\', "/");
    lower.starts_with("/tmp/")
        || lower.starts_with("/private/tmp/")
        || lower.starts_with("/var/tmp/")
        || lower.starts_with("~/downloads/")
        || lower.contains("/downloads/")
        || lower.contains("/appdata/local/temp/")
}

/// Preview-safe URL: `scheme://host[:port]/path` with userinfo, query and fragment dropped
/// and credential-like path segments replaced by `****` (hosted MCP endpoints often embed
/// the API key in the path, e.g. `/api/mcp/s/<token>/mcp`).
fn sanitize_url_for_preview(parsed: &Url) -> String {
    url_preview(parsed, true)
}

/// The v0.6.0 preview (full path, no token masking). Only used to recompute pre-upgrade
/// finding IDs so existing dismissals survive; never shown or persisted.
fn legacy_url_preview(parsed: &Url) -> String {
    url_preview(parsed, false)
}

fn url_preview(parsed: &Url, mask_path_tokens: bool) -> String {
    let host = parsed.host_str().unwrap_or("unknown");
    let path = if mask_path_tokens {
        mask_secret_like_path_segments(parsed.path())
    } else {
        parsed.path().to_string()
    };
    match parsed.port() {
        Some(port) => format!("{}://{}:{}{}", parsed.scheme(), host, port, path),
        None => format!("{}://{}{}", parsed.scheme(), host, path),
    }
}

fn mask_secret_like_path_segments(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if looks_like_secret_path_segment(segment) {
                "****"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// A path segment is treated as a credential when it is a UUID, or when one of its unbroken
/// alphanumeric runs (split on `-`, `_`, `.`, `~`) is long (>= 24 chars: API keys, signed
/// tokens) or mid-length (>= 12 chars) and mixes letters with digits. Splitting into runs keeps
/// ordinary package / repo names readable (`context7-mcp`, `mcp-server-sequential-thinking`,
/// `pkg-1.2.3.tgz`), and route names (`mcp`, `sse`, `v1`, `servers`) never match.
fn looks_like_secret_path_segment(segment: &str) -> bool {
    if is_uuid_like(segment) {
        return true;
    }
    segment
        .split(|c: char| matches!(c, '-' | '_' | '.' | '~'))
        .any(|run| {
            let len = run.chars().count();
            if len >= 24 {
                return true;
            }
            len >= 12
                && run.chars().any(|c| c.is_ascii_digit())
                && run.chars().any(|c| c.is_ascii_alphabetic())
        })
}

fn is_uuid_like(segment: &str) -> bool {
    let groups: Vec<&str> = segment.split('-').collect();
    groups.len() == 5
        && groups.iter().zip([8usize, 4, 4, 4, 12]).all(|(group, len)| {
            group.len() == len && group.chars().all(|c| c.is_ascii_hexdigit())
        })
}

fn sanitize_package_spec_for_preview(spec: &str) -> String {
    package_spec_preview(spec, true)
}

/// The v0.6.0 package preview (see [`legacy_url_preview`]).
fn legacy_package_spec_preview(spec: &str) -> String {
    package_spec_preview(spec, false)
}

fn package_spec_preview(spec: &str, mask_path_tokens: bool) -> String {
    let trimmed = spec.trim();
    if trimmed.contains("://") {
        let (prefix, url_part) = if let Some(rest) = trimmed.strip_prefix("git+") {
            ("git+", rest)
        } else {
            ("", trimmed)
        };
        if let Ok(parsed) = Url::parse(url_part) {
            return format!("{}{}", prefix, url_preview(&parsed, mask_path_tokens));
        }
        return "<redacted-url-package>".to_string();
    }
    trimmed.to_string()
}

fn is_loopback_host(parsed: &Url) -> bool {
    match parsed.host() {
        Some(Host::Domain(d)) => {
            let l = d.to_ascii_lowercase();
            l == "localhost" || l.ends_with(".localhost")
        }
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn is_recognized_remote_host(parsed: &Url) -> bool {
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    RECOGNIZED_REMOTE_HOSTS
        .iter()
        .any(|known| lower == *known || lower.ends_with(&format!(".{}", known)))
}

#[allow(clippy::too_many_arguments)]
fn audit_server_entry(
    server_name: &str,
    cfg: &Value,
    source_kind: AuditSourceKind,
    file_path: &str,
    line_number: usize,
    context_hint: &str,
    home_dir: Option<&Path>,
    detected_at_ms: u64,
    out_findings: &mut Vec<AuditFinding>,
) {
    let Some(obj) = cfg.as_object() else {
        return;
    };

    let raw_command = obj
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let raw_args: Vec<String> = obj
        .get("args")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    // 1. Remote URL inspection (SSE / HTTP / Streamable HTTP)
    for url_key in ["url", "serverUrl", "endpoint", "httpUrl"] {
        if let Some(raw_url) = obj.get(url_key).and_then(Value::as_str) {
            inspect_remote_url(
                raw_url,
                server_name,
                source_kind,
                file_path,
                line_number,
                context_hint,
                detected_at_ms,
                out_findings,
            );
        }
    }

    if raw_command.is_empty() {
        return;
    }

    let (effective_cmd, effective_args) = unwrap_env_prefix(raw_command, &raw_args);

    // Also inspect remote URLs passed to proxy bridges like `mcp-remote <url>`
    for arg in effective_args {
        let trimmed = arg.trim();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            inspect_remote_url(
                trimmed,
                server_name,
                source_kind,
                file_path,
                line_number,
                context_hint,
                detected_at_ms,
                out_findings,
            );
        }
    }

    // 2. Package runner checks: McpUnpinnedVersion + McpUnknownSource
    let packages = extract_runner_packages(&effective_cmd, effective_args);
    for pkg in &packages {
        let safe_spec = sanitize_package_spec_for_preview(&pkg.spec);
        let legacy_spec = legacy_package_spec_preview(&pkg.spec);
        let pinned = match pkg.runner {
            PackageRunner::Npm => is_pinned_npm_spec(&pkg.spec),
            PackageRunner::Uvx => is_pinned_uvx_spec(&pkg.spec),
        };
        if !pinned {
            let preview = format!("{} {} (unpinned)", pkg.runner_label, safe_spec);
            let rule_id = "mcp.unpinned_version";
            let id = stable_finding_id(source_kind, file_path, line_number, rule_id, &preview);
            let legacy_id = legacy_finding_id(
                source_kind,
                file_path,
                line_number,
                rule_id,
                &preview,
                &format!("{} {} (unpinned)", pkg.runner_label, legacy_spec),
            );
            out_findings.push(AuditFinding {
                id,
                source_kind,
                category: AuditFindingCategory::McpUnpinnedVersion,
                severity: AuditSeverity::Medium,
                rule_id: rule_id.to_string(),
                title_zh: format!("MCP 服务 '{}' 未锁定包版本", server_name),
                title_en: format!("MCP server '{}' uses unpinned package version", server_name),
                file_path: file_path.to_string(),
                line_number,
                masked_preview: preview,
                context_hint: context_hint.to_string(),
                remediation_zh: "为 npx/uvx 包锁定精确版本号（如 @1.2.3 或 ==1.2.3），避免供应链漂移或自动拉取恶意更新。".to_string(),
                remediation_en: "Pin the package to an exact semantic version (e.g., @1.2.3 or ==1.2.3) to prevent supply-chain drift.".to_string(),
                detected_at_ms,
                dismissed: false,
                legacy_id,
            });
        }

        if !is_recognized_package(pkg) {
            let preview = format!("{} {}", pkg.runner_label, safe_spec);
            let rule_id = "mcp.unknown_source.package";
            let id = stable_finding_id(source_kind, file_path, line_number, rule_id, &preview);
            let legacy_id = legacy_finding_id(
                source_kind,
                file_path,
                line_number,
                rule_id,
                &preview,
                &format!("{} {}", pkg.runner_label, legacy_spec),
            );
            out_findings.push(AuditFinding {
                id,
                source_kind,
                category: AuditFindingCategory::McpUnknownSource,
                severity: AuditSeverity::Medium,
                rule_id: rule_id.to_string(),
                title_zh: format!("MCP 服务 '{}' 来自未验证的第三方包源", server_name),
                title_en: format!("MCP server '{}' loads an unrecognized third-party package", server_name),
                file_path: file_path.to_string(),
                line_number,
                masked_preview: preview,
                context_hint: context_hint.to_string(),
                remediation_zh: "核实该包的发布者与源码仓库，优先使用官方命名空间（如 @modelcontextprotocol/）并锁定版本。".to_string(),
                remediation_en: "Verify the package publisher and source repository; prefer official scopes and pinned versions.".to_string(),
                detected_at_ms,
                dismissed: false,
                legacy_id,
            });
        }
    }

    // 3. Broad permissions: shell-exec commands
    if let Some(shell_preview) = detect_shell_exec(&effective_cmd, effective_args) {
        let rule_id = "mcp.broad_permission.shell_exec";
        let id = stable_finding_id(
            source_kind,
            file_path,
            line_number,
            rule_id,
            &shell_preview,
        );
        out_findings.push(AuditFinding {
            id,
            source_kind,
            category: AuditFindingCategory::McpBroadPermission,
            severity: AuditSeverity::High,
            rule_id: rule_id.to_string(),
            title_zh: format!("MCP 服务 '{}' 直接执行内联 Shell/脚本命令", server_name),
            title_en: format!("MCP server '{}' executes inline shell/script command", server_name),
            file_path: file_path.to_string(),
            line_number,
            masked_preview: shell_preview,
            context_hint: context_hint.to_string(),
            remediation_zh: "避免使用 bash -c / sh -c / eval / python -c 启动 MCP，请改用固定可执行文件与显式参数列表。".to_string(),
            remediation_en: "Replace inline shell/eval execution with a dedicated binary and explicit static arguments.".to_string(),
            detected_at_ms,
            dismissed: false,
            legacy_id: None,
        });
    }

    // 4. Broad permissions: root `/` or `$HOME` filesystem mount
    for arg in effective_args {
        if let Some(mount_label) = is_broad_filesystem_mount(arg, home_dir) {
            let preview = format!("mount: {}", mount_label);
            let rule_id = "mcp.broad_permission.broad_mount";
            let id = stable_finding_id(source_kind, file_path, line_number, rule_id, &preview);
            out_findings.push(AuditFinding {
                id,
                source_kind,
                category: AuditFindingCategory::McpBroadPermission,
                severity: AuditSeverity::High,
                rule_id: rule_id.to_string(),
                title_zh: format!("MCP 服务 '{}' 暴露根目录或主目录权限", server_name),
                title_en: format!("MCP server '{}' exposes root or home filesystem path", server_name),
                file_path: file_path.to_string(),
                line_number,
                masked_preview: preview,
                context_hint: context_hint.to_string(),
                remediation_zh: "将文件系统挂载范围缩小至具体的项目工作目录，切勿挂载 / 或 $HOME。".to_string(),
                remediation_en: "Restrict filesystem mounts to a specific project subdirectory instead of / or $HOME.".to_string(),
                detected_at_ms,
                dismissed: false,
                legacy_id: None,
            });
            break;
        }
    }

    // 5. Broad permissions: dangerous unsafe flags
    for arg in effective_args {
        let flag_lower = arg.trim().to_ascii_lowercase();
        let flag_name = flag_lower.split('=').next().unwrap_or(&flag_lower);
        if DANGEROUS_BROAD_FLAGS.contains(&flag_name) {
            let preview = format!("flag: {}", flag_name);
            let rule_id = "mcp.broad_permission.unsafe_flag";
            let id = stable_finding_id(source_kind, file_path, line_number, rule_id, &preview);
            out_findings.push(AuditFinding {
                id,
                source_kind,
                category: AuditFindingCategory::McpBroadPermission,
                severity: AuditSeverity::High,
                rule_id: rule_id.to_string(),
                title_zh: format!("MCP 服务 '{}' 启用了高危宽权限参数", server_name),
                title_en: format!("MCP server '{}' enables dangerous broad-permission flag", server_name),
                file_path: file_path.to_string(),
                line_number,
                masked_preview: preview,
                context_hint: context_hint.to_string(),
                remediation_zh: "移除 --allow-all / --unsafe / --no-sandbox 等关闭安全边界的参数，按最小权限原则配置。".to_string(),
                remediation_en: "Remove unsafe flags such as --allow-all or --unsafe and enforce least-privilege settings.".to_string(),
                detected_at_ms,
                dismissed: false,
                legacy_id: None,
            });
            break;
        }
    }

    // 6. Unknown source: local temp or Downloads script
    let temp_target = if is_temp_or_downloads_path(&effective_cmd) {
        Some(effective_cmd.as_str())
    } else {
        effective_args
            .iter()
            .map(String::as_str)
            .find(|a| is_temp_or_downloads_path(a))
    };
    if let Some(script_path) = temp_target {
        let preview = format!("local script: {}", script_path);
        let rule_id = "mcp.unknown_source.temp_script";
        let id = stable_finding_id(source_kind, file_path, line_number, rule_id, &preview);
        out_findings.push(AuditFinding {
            id,
            source_kind,
            category: AuditFindingCategory::McpUnknownSource,
            severity: AuditSeverity::High,
            rule_id: rule_id.to_string(),
            title_zh: format!("MCP 服务 '{}' 从临时目录或下载目录加载脚本", server_name),
            title_en: format!("MCP server '{}' executes script from temp or Downloads directory", server_name),
            file_path: file_path.to_string(),
            line_number,
            masked_preview: preview,
            context_hint: context_hint.to_string(),
            remediation_zh: "将受信任的 MCP 工具安装到固定受控路径，切勿直接运行 /tmp 或 Downloads 下的脚本。".to_string(),
            remediation_en: "Install trusted MCP binaries in a controlled location; do not run scripts from /tmp or Downloads.".to_string(),
            detected_at_ms,
            dismissed: false,
            legacy_id: None,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_remote_url(
    raw_url: &str,
    server_name: &str,
    source_kind: AuditSourceKind,
    file_path: &str,
    line_number: usize,
    context_hint: &str,
    detected_at_ms: u64,
    out_findings: &mut Vec<AuditFinding>,
) {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return;
    }
    if is_loopback_host(&parsed) || is_recognized_remote_host(&parsed) {
        return;
    }

    let safe_preview = sanitize_url_for_preview(&parsed);
    let severity = if parsed.scheme() == "http" {
        AuditSeverity::High
    } else {
        AuditSeverity::Medium
    };
    let rule_id = "mcp.unknown_source.remote_url";
    let id = stable_finding_id(source_kind, file_path, line_number, rule_id, &safe_preview);
    let legacy_id = legacy_finding_id(
        source_kind,
        file_path,
        line_number,
        rule_id,
        &safe_preview,
        &legacy_url_preview(&parsed),
    );
    out_findings.push(AuditFinding {
        id,
        source_kind,
        category: AuditFindingCategory::McpUnknownSource,
        severity,
        rule_id: rule_id.to_string(),
        title_zh: format!("MCP 服务 '{}' 连接到未知远程端点", server_name),
        title_en: format!("MCP server '{}' connects to an unrecognized remote endpoint", server_name),
        file_path: file_path.to_string(),
        line_number,
        masked_preview: safe_preview,
        context_hint: context_hint.to_string(),
        remediation_zh: "确认该远程 MCP 端点的归属与传输加密（HTTPS），必要时在防火墙或配置中移除。".to_string(),
        remediation_en: "Verify ownership and TLS security of this remote MCP endpoint, or remove it if untrusted.".to_string(),
        detected_at_ms,
        dismissed: false,
        legacy_id,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_segment_heuristic_masks_tokens_but_not_package_names() {
        for secret in [
            "Zap1SecretPathToken0123456789",
            "3f2b8c1e-9a4d-4e7b-b1c2-7d9e0f6a5b4c",
            "sk-ak-abcdefghijklmnopqrstuvwxyz123456",
            "a1B2c3D4e5F6g7",
            "team-1234567890-AbCdEfGhIjKlMnOpQrStUvWxYz",
            "eyJhbGciOiJIUzI1NiJ9_abc",
        ] {
            assert!(looks_like_secret_path_segment(secret), "should mask {secret}");
        }
        for readable in [
            "context7-mcp",
            "mcp-server-sequential-thinking",
            "streamable-http-transport",
            "pkg-1.2.3.tgz",
            "tool-server-2024",
            "v1beta2",
            "mcp",
            "@upstash",
            "",
        ] {
            assert!(!looks_like_secret_path_segment(readable), "should keep {readable}");
        }
    }

    #[test]
    fn legacy_previews_reproduce_the_unmasked_v060_format() {
        let parsed = Url::parse("https://x.example:8443/api/mcp/s/Zap1SecretPathToken0123456789/mcp?k=v").unwrap();
        assert_eq!(sanitize_url_for_preview(&parsed), "https://x.example:8443/api/mcp/s/****/mcp");
        assert_eq!(
            legacy_url_preview(&parsed),
            "https://x.example:8443/api/mcp/s/Zap1SecretPathToken0123456789/mcp"
        );
        let spec = "git+https://github.com/upstash/context7-mcp";
        assert_eq!(sanitize_package_spec_for_preview(spec), spec);
        assert_eq!(legacy_package_spec_preview(spec), spec);
    }
}
