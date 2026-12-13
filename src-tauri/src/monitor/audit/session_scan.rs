use super::{
    legacy_finding_id, stable_finding_id, AuditFinding, AuditFindingCategory, AuditSeverity,
    AuditSourceKind,
};
use crate::monitor::now_ms;
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};

const MAX_SCAN_DEPTH: usize = 16;
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB safety cap per JSONL line

#[derive(Debug, Clone, Default)]
pub struct SessionScanRoots {
    pub claude_projects_dir: Option<PathBuf>,
    pub codex_sessions_dir: Option<PathBuf>,
}

impl SessionScanRoots {
    pub fn system_defaults() -> Self {
        let home = dirs::home_dir();
        Self {
            claude_projects_dir: home.as_ref().map(|h| h.join(".claude").join("projects")),
            codex_sessions_dir: home.as_ref().map(|h| h.join(".codex").join("sessions")),
        }
    }
}

#[derive(Debug, Default)]
pub struct SessionScanResult {
    pub findings: Vec<AuditFinding>,
    pub scanned_files: usize,
}

static RE_AWS_ACCESS_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b").expect("valid aws key regex"));

static RE_AWS_SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:aws_secret_access_key|aws_secret_key)\s*[:=]\s*['\x22]?([A-Za-z0-9/+=]{40})['\x22]?")
        .expect("valid aws secret regex")
});

static RE_ANTHROPIC_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,})\b").expect("valid anthropic regex")
});

static RE_OPENAI_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20,})\b")
        .expect("valid openai regex")
});

static RE_GITHUB_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
        .expect("valid github regex")
});

static RE_SLACK_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(xox[baprs]-[A-Za-z0-9-]{16,})\b").expect("valid slack regex")
});

static RE_STRIPE_LIVE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(sk_live_[A-Za-z0-9]{16,})\b").expect("valid stripe regex")
});

static RE_GOOGLE_API_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(AIza[0-9A-Za-z_-]{35})\b").expect("valid google api key regex")
});

static RE_PEM_PRIVATE_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)").expect("valid pem regex")
});

static RE_ENV_SECRET_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)\b(OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|STRIPE_SECRET_KEY|GITHUB_TOKEN|PRIVATE_KEY)\s*=\s*['\x22]?([^\s'\x22`,;}\]]{8,})['\x22]?",
    )
    .expect("valid env secret assignment regex")
});

static RE_DATABASE_URL_CREDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)\b(DATABASE_URL)\s*=\s*['\x22]?([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:@'\x22/]+:[^\s@'\x22/]+@[^\s'\x22`,;}\]]+)['\x22]?",
    )
    .expect("valid database url regex")
});

/// Masks a detected *typed* token (AWS / OpenAI / GitHub / Slack / ... keys whose first
/// characters are a public, well-known prefix). Never reveals more than 25% of the token:
/// - `< 16` chars: `****`
/// - `16..32` chars: first 4 chars + `****` (e.g. `AKIA****`)
/// - `>= 32` chars: first 4 chars + `****` + last 4 chars
pub fn mask_secret(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() < 16 {
        return "****".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    if chars.len() < 32 {
        return format!("{}****", prefix);
    }
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{}****{}", prefix, suffix)
}

/// Masks a *generic* secret value (e.g. `PRIVATE_KEY=<value>` from a `.env` dump) that has
/// no public prefix: only the last 4 chars of long (`>= 32` chars) values are ever shown,
/// enough to tell which credential needs rotating without exposing its contents.
pub fn mask_generic_secret(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() < 32 {
        return "****".to_string();
    }
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("****{}", suffix)
}

/// `mask_secret` as shipped in v0.6.0 (first 4 + `****` + last 4 for `>= 12` chars). Only used
/// to recompute pre-upgrade finding IDs so existing dismissals survive the stricter masking;
/// its output is never shown or persisted.
fn legacy_mask_secret(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() < 12 {
        return "****".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{}****{}", prefix, suffix)
}

/// What a session finding shows, plus identity inputs that must never be shown or persisted.
struct FindingPreview<'a> {
    /// Masked text shown to the user and hashed into the finding ID.
    masked: String,
    /// Raw matched value: only used in memory to tell distinct secrets on one line apart.
    raw: &'a str,
    /// The preview v0.6.0 produced for the same match (dismissal migration).
    legacy: String,
}

impl<'a> FindingPreview<'a> {
    /// Typed token whose first characters are a public prefix.
    fn typed(raw: &'a str) -> Self {
        Self {
            masked: mask_secret(raw),
            raw,
            legacy: legacy_mask_secret(raw),
        }
    }

    /// Generic secret value with no public prefix (e.g. an AWS Secret Access Key).
    fn generic(raw: &'a str) -> Self {
        Self {
            masked: mask_generic_secret(raw),
            raw,
            legacy: legacy_mask_secret(raw),
        }
    }

    /// `KEY=<value>` assignment of a generic secret.
    fn env_assignment(key: &str, raw: &'a str) -> Self {
        Self {
            masked: format!("{}={}", key, mask_generic_secret(raw)),
            raw,
            legacy: format!("{}={}", key, legacy_mask_secret(raw)),
        }
    }

    /// Preview whose format did not change since v0.6.0.
    fn unchanged(masked: String, raw: &'a str) -> Self {
        Self {
            legacy: masked.clone(),
            masked,
            raw,
        }
    }
}

/// In-memory-only fingerprint of a raw secret for same-line dedup; never stored or shown.
fn raw_fingerprint(raw: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    raw.hash(&mut hasher);
    hasher.finish()
}

fn is_placeholder_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.contains("****") {
        return true;
    }
    if trimmed.starts_with('$') || (trimmed.starts_with('<') && trimmed.ends_with('>')) {
        return true;
    }
    if let Some(first) = trimmed.chars().next() {
        if trimmed.chars().all(|c| c == first) {
            return true;
        }
    }
    false
}

/// Stream-scan Claude Code and Codex JSONL session directories (read-only).
pub fn scan_sessions(roots: &SessionScanRoots, lookback_days: u32) -> SessionScanResult {
    let mut result = SessionScanResult::default();
    let effective_days = lookback_days.max(1);
    let cutoff = SystemTime::now().checked_sub(Duration::from_secs(u64::from(effective_days) * 86_400));
    let detected_at_ms = now_ms();

    let mut targets: Vec<(PathBuf, AuditSourceKind)> = Vec::new();
    if let Some(ref claude_dir) = roots.claude_projects_dir {
        collect_jsonl_files(claude_dir, AuditSourceKind::ClaudeCodeSession, cutoff, 0, &mut targets);
    }
    if let Some(ref codex_dir) = roots.codex_sessions_dir {
        collect_jsonl_files(codex_dir, AuditSourceKind::CodexSession, cutoff, 0, &mut targets);
    }

    targets.sort_by(|a, b| a.0.cmp(&b.0));

    for (path, source_kind) in targets {
        if scan_jsonl_file(&path, source_kind, detected_at_ms, &mut result.findings) {
            result.scanned_files += 1;
        }
    }

    result
}

fn collect_jsonl_files(
    dir: &Path,
    source_kind: AuditSourceKind,
    cutoff: Option<SystemTime>,
    depth: usize,
    out: &mut Vec<(PathBuf, AuditSourceKind)>,
) {
    if depth > MAX_SCAN_DEPTH || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        // Never follow symlinks to avoid cycles or escaping expected directories.
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_jsonl_files(&path, source_kind, cutoff, depth + 1, out);
        } else if ft.is_file() {
            let is_jsonl = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("jsonl"))
                .unwrap_or(false);
            if !is_jsonl {
                continue;
            }
            if let Some(min_mtime) = cutoff {
                let mtime_ok = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .map(|mt| mt >= min_mtime)
                    .unwrap_or(false);
                if !mtime_ok {
                    continue;
                }
            }
            out.push((path, source_kind));
        }
    }
}

/// Reads one line into `buf` up to `MAX_LINE_BYTES`, draining any excess bytes until `\n` or EOF.
/// Returns `Ok(0)` at EOF.
fn read_bounded_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> std::io::Result<usize> {
    buf.clear();
    let mut total_read = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total_read);
        }
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let consume_len = match newline_pos {
            Some(pos) => pos + 1,
            None => available.len(),
        };
        if buf.len() < MAX_LINE_BYTES {
            let remaining = MAX_LINE_BYTES - buf.len();
            let take_len = consume_len.min(remaining);
            buf.extend_from_slice(&available[..take_len]);
        }
        reader.consume(consume_len);
        total_read += consume_len;
        if newline_pos.is_some() {
            return Ok(total_read);
        }
    }
}

fn scan_jsonl_file(
    path: &Path,
    source_kind: AuditSourceKind,
    detected_at_ms: u64,
    out_findings: &mut Vec<AuditFinding>,
) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let file_path = path.to_string_lossy().to_string();
    let mut line_buf = Vec::with_capacity(8 * 1024);
    let mut line_number: usize = 0;

    loop {
        match read_bounded_line(&mut reader, &mut line_buf) {
            Ok(0) => break,
            Ok(_) => {
                line_number += 1;
                let line_str = String::from_utf8_lossy(&line_buf);
                let trimmed = line_str.trim();
                if trimmed.is_empty() {
                    continue;
                }

                let mut seen_line_ids: HashSet<String> = HashSet::new();
                if let Ok(json_val) = serde_json::from_str::<Value>(trimmed) {
                    walk_json_for_secrets(
                        &json_val,
                        "session_record",
                        source_kind,
                        &file_path,
                        line_number,
                        detected_at_ms,
                        &mut seen_line_ids,
                        out_findings,
                    );
                } else {
                    scan_text_segment(
                        trimmed,
                        "raw_line",
                        source_kind,
                        &file_path,
                        line_number,
                        detected_at_ms,
                        &mut seen_line_ids,
                        out_findings,
                    );
                }
            }
            Err(_) => break,
        }
    }

    line_buf.clear();
    true
}

fn refine_object_context(obj: &serde_json::Map<String, Value>, current: &'static str) -> &'static str {
    if let Some(t) = obj.get("type").and_then(Value::as_str) {
        match t {
            "tool_result" => return "tool_result",
            "function_call_output" | "custom_tool_call_output" | "tool_output" => {
                return "tool_output";
            }
            "tool_use" => return "tool_use",
            "function_call" | "custom_tool_call" | "tool_call" => return "tool_call",
            "user" | "user_message" => return "user_message",
            "assistant" | "agent_message" => return "assistant_message",
            "system" => return "system_message",
            _ => {}
        }
    }
    if let Some(role) = obj.get("role").and_then(Value::as_str) {
        match role {
            "tool" => return "tool_output",
            "user" => return "user_message",
            "assistant" => return "assistant_message",
            "system" => return "system_message",
            _ => {}
        }
    }
    current
}

#[allow(clippy::too_many_arguments)]
fn walk_json_for_secrets(
    value: &Value,
    context_hint: &'static str,
    source_kind: AuditSourceKind,
    file_path: &str,
    line_number: usize,
    detected_at_ms: u64,
    seen_line_ids: &mut HashSet<String>,
    out_findings: &mut Vec<AuditFinding>,
) {
    match value {
        Value::String(text) if text.len() >= 12 => {
            scan_text_segment(
                text,
                context_hint,
                source_kind,
                file_path,
                line_number,
                detected_at_ms,
                seen_line_ids,
                out_findings,
            );
        }
        Value::Array(items) => {
            for item in items {
                walk_json_for_secrets(
                    item,
                    context_hint,
                    source_kind,
                    file_path,
                    line_number,
                    detected_at_ms,
                    seen_line_ids,
                    out_findings,
                );
            }
        }
        Value::Object(map) => {
            let obj_ctx = refine_object_context(map, context_hint);
            for (k, v) in map {
                let child_ctx = match k.as_str() {
                    "toolUseResult" | "tool_result" => "tool_result",
                    "tool_output" => "tool_output",
                    _ => obj_ctx,
                };
                walk_json_for_secrets(
                    v,
                    child_ctx,
                    source_kind,
                    file_path,
                    line_number,
                    detected_at_ms,
                    seen_line_ids,
                    out_findings,
                );
            }
        }
        _ => {}
    }
}

struct SecretRuleMeta {
    rule_id: &'static str,
    severity: AuditSeverity,
    title_zh: &'static str,
    title_en: &'static str,
    remediation_zh: &'static str,
    remediation_en: &'static str,
}

const RULE_AWS_ACCESS_KEY: SecretRuleMeta = SecretRuleMeta {
    rule_id: "secret.aws_access_key",
    severity: AuditSeverity::High,
    title_zh: "会话日志中检测到 AWS Access Key ID",
    title_en: "AWS Access Key ID exposed in session log",
    remediation_zh: "立即在 AWS IAM 轮换或吊销该访问密钥，并清理本地会话日志。",
    remediation_en: "Rotate or revoke this IAM access key immediately in AWS and prune the local session log.",
};

const RULE_AWS_SECRET_KEY: SecretRuleMeta = SecretRuleMeta {
    rule_id: "secret.aws_secret_access_key",
    severity: AuditSeverity::High,
    title_zh: "会话日志中检测到 AWS Secret Access Key",
    title_en: "AWS Secret Access Key exposed in session log",
    remediation_zh: "立即在 AWS IAM 轮换该 Secret Key，避免通过 AI 工具输出 .env 或凭证文件。",
    remediation_en: "Rotate this AWS Secret Access Key immediately and prevent agents from reading credential files.",
};

const RULE_ANTHROPIC_KEY: SecretRuleMeta = SecretRuleMeta {
    rule_id: "secret.anthropic_api_key",
    severity: AuditSeverity::High,
    title_zh: "会话日志中检测到 Anthropic API Key",
    title_en: "Anthropic API Key exposed in session log",
    remediation_zh: "立即前往 Anthropic Console 吊销并重新生成该 API Key，并清理对应会话记录。",
    remediation_en: "Revoke and regenerate this API key in the Anthropic Console, then purge the affected session log.",
};

const RULE_OPENAI_KEY: SecretRuleMeta = SecretRuleMeta {
    rule_id: "secret.openai_api_key",
    severity: AuditSeverity::High,
    title_zh: "会话日志中检测到 OpenAI API Key",
    title_en: "OpenAI API Key exposed in session log",
    remediation_zh: "立即在 OpenAI Platform 吊销该密钥并生成新密钥，避免将其粘贴到对话或命令输出中。",
    remediation_en: "Revoke this key in OpenAI Platform and issue a replacement; avoid exposing keys in prompts or tool output.",
};

const RULE_GITHUB_TOKEN: SecretRuleMeta = SecretRuleMeta {
    rule_id: "secret.github_token",
    severity: AuditSeverity::High,
    title_zh: "会话日志中检测到 GitHub 访问令牌",
    title_en: "GitHub access token exposed in session log",
    remediation_zh: "立即在 GitHub Settings -> Developer settings 吊销该令牌并检查仓库审计日志。",
    remediation_en: "Revoke this token in GitHub Developer Settings immediately and review repository audit logs.",
};

const RULE_SLACK_TOKEN: SecretRuleMeta = SecretRuleMeta {
    rule_id: "secret.slack_token",
    severity: AuditSeverity::High,
    title_zh: "会话日志中检测到 Slack Token",
    title_en: "Slack token exposed in session log",
    remediation_zh: "立即在 Slack App 管理后台轮换该令牌并清理本地会话记录。",
    remediation_en: "Rotate this token in your Slack App dashboard immediately and clean up the local session log.",
};

const RULE_STRIPE_KEY: SecretRuleMeta = SecretRuleMeta {
    rule_id: "secret.stripe_live_key",
    severity: AuditSeverity::High,
    title_zh: "会话日志中检测到 Stripe 生产密钥",
    title_en: "Stripe live secret key exposed in session log",
    remediation_zh: "立即在 Stripe Dashboard 滚动更换生产 API Key 并核查异常调用。",
    remediation_en: "Roll this live API key immediately in the Stripe Dashboard and inspect recent API activity.",
};

const RULE_GOOGLE_KEY: SecretRuleMeta = SecretRuleMeta {
    rule_id: "secret.google_api_key",
    severity: AuditSeverity::High,
    title_zh: "会话日志中检测到 Google API Key",
    title_en: "Google API Key exposed in session log",
    remediation_zh: "立即在 Google Cloud Console 轮换该密钥并配置来源/API 限制。",
    remediation_en: "Rotate this key in Google Cloud Console and apply strict API and origin restrictions.",
};

const RULE_PEM_KEY: SecretRuleMeta = SecretRuleMeta {
    rule_id: "secret.pem_private_key",
    severity: AuditSeverity::High,
    title_zh: "会话日志中检测到 PEM 私钥",
    title_en: "PEM private key exposed in session log",
    remediation_zh: "立即吊销对应证书或 SSH/签名私钥并重新生成，严禁让 Agent 读取私钥文件。",
    remediation_en: "Revoke and replace the compromised private key/certificate immediately; block agent access to key files.",
};

const RULE_ENV_ASSIGN: SecretRuleMeta = SecretRuleMeta {
    rule_id: "secret.env_assignment",
    severity: AuditSeverity::High,
    title_zh: "会话日志中检测到高危环境变量密钥",
    title_en: "High-risk environment secret assignment exposed in session log",
    remediation_zh: "轮换对应环境变量凭证，并为 .env 文件配置 .claudeignore / 访问隔离。",
    remediation_en: "Rotate the exposed credential and exclude .env files from agent tool access.",
};

const RULE_DATABASE_URL: SecretRuleMeta = SecretRuleMeta {
    rule_id: "secret.database_url",
    severity: AuditSeverity::High,
    title_zh: "会话日志中检测到含凭据的 DATABASE_URL",
    title_en: "Database connection string with credentials exposed in session log",
    remediation_zh: "立即修改数据库密码并检查访问白名单，避免在命令输出中打印 DATABASE_URL。",
    remediation_en: "Rotate the database password immediately and prevent tools from echoing DATABASE_URL.",
};

#[allow(clippy::too_many_arguments)]
fn push_finding(
    meta: &SecretRuleMeta,
    preview: FindingPreview<'_>,
    context_hint: &str,
    source_kind: AuditSourceKind,
    file_path: &str,
    line_number: usize,
    detected_at_ms: u64,
    seen_line_ids: &mut HashSet<String>,
    out_findings: &mut Vec<AuditFinding>,
) {
    let base_id = stable_finding_id(
        source_kind,
        file_path,
        line_number,
        meta.rule_id,
        &preview.masked,
    );
    // The same secret often appears several times in one record (e.g. a tool result echoed in
    // two fields): report it once.
    if !seen_line_ids.insert(format!("{}\u{0}{:016x}", base_id, raw_fingerprint(preview.raw))) {
        return;
    }
    // Distinct secrets can share a masked preview (every AWS access key ID masks to
    // `AKIA****`); give each further one its own occurrence suffix instead of dropping it.
    let mut occurrence = 1usize;
    while !seen_line_ids.insert(format!("{}#{}", base_id, occurrence)) {
        occurrence += 1;
    }
    let (id, legacy_id) = if occurrence == 1 {
        let legacy_id = legacy_finding_id(
            source_kind,
            file_path,
            line_number,
            meta.rule_id,
            &preview.masked,
            &preview.legacy,
        );
        (base_id, legacy_id)
    } else {
        let id = stable_finding_id(
            source_kind,
            file_path,
            line_number,
            meta.rule_id,
            &format!("{}#{}", preview.masked, occurrence),
        );
        // v0.6.0 told these apart by their (then wider) previews. When the preview format did
        // not change, that "legacy" ID would be the first occurrence's current ID, so dismissing
        // the first secret would silently dismiss this different one too.
        let legacy_id = (preview.legacy != preview.masked).then(|| {
            stable_finding_id(source_kind, file_path, line_number, meta.rule_id, &preview.legacy)
        });
        (id, legacy_id)
    };
    let masked_preview = preview.masked;
    out_findings.push(AuditFinding {
        id,
        source_kind,
        category: AuditFindingCategory::SessionSecretLeak,
        severity: meta.severity,
        rule_id: meta.rule_id.to_string(),
        title_zh: meta.title_zh.to_string(),
        title_en: meta.title_en.to_string(),
        file_path: file_path.to_string(),
        line_number,
        masked_preview,
        context_hint: context_hint.to_string(),
        remediation_zh: meta.remediation_zh.to_string(),
        remediation_en: meta.remediation_en.to_string(),
        detected_at_ms,
        dismissed: false,
        legacy_id,
    });
}

fn overlaps_any(span: (usize, usize), covered: &[(usize, usize)]) -> bool {
    covered
        .iter()
        .any(|&(s, e)| span.0 < e && span.1 > s)
}

#[allow(clippy::too_many_arguments)]
fn scan_text_segment(
    text: &str,
    context_hint: &str,
    source_kind: AuditSourceKind,
    file_path: &str,
    line_number: usize,
    detected_at_ms: u64,
    seen_line_ids: &mut HashSet<String>,
    out_findings: &mut Vec<AuditFinding>,
) {
    let mut covered_spans: Vec<(usize, usize)> = Vec::new();

    // 1. AWS Access Key ID
    for cap in RE_AWS_ACCESS_KEY.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let raw = m.as_str();
            if !is_placeholder_value(raw) {
                covered_spans.push((m.start(), m.end()));
                push_finding(
                    &RULE_AWS_ACCESS_KEY,
                    FindingPreview::typed(raw),
                    context_hint,
                    source_kind,
                    file_path,
                    line_number,
                    detected_at_ms,
                    seen_line_ids,
                    out_findings,
                );
            }
        }
    }

    // 2. AWS Secret Access Key assignment
    for cap in RE_AWS_SECRET_KEY.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let raw = m.as_str();
            if !is_placeholder_value(raw) {
                covered_spans.push((m.start(), m.end()));
                push_finding(
                    &RULE_AWS_SECRET_KEY,
                    // No public prefix: show at most the last 4 characters.
                    FindingPreview::generic(raw),
                    context_hint,
                    source_kind,
                    file_path,
                    line_number,
                    detected_at_ms,
                    seen_line_ids,
                    out_findings,
                );
            }
        }
    }

    // 3. Anthropic API Key
    for cap in RE_ANTHROPIC_KEY.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let raw = m.as_str();
            if !is_placeholder_value(raw) {
                covered_spans.push((m.start(), m.end()));
                push_finding(
                    &RULE_ANTHROPIC_KEY,
                    FindingPreview::typed(raw),
                    context_hint,
                    source_kind,
                    file_path,
                    line_number,
                    detected_at_ms,
                    seen_line_ids,
                    out_findings,
                );
            }
        }
    }

    // 4. OpenAI API Key (excluding sk-ant-*)
    for cap in RE_OPENAI_KEY.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let raw = m.as_str();
            if !raw.starts_with("sk-ant")
                && !is_placeholder_value(raw)
                && !overlaps_any((m.start(), m.end()), &covered_spans)
            {
                covered_spans.push((m.start(), m.end()));
                push_finding(
                    &RULE_OPENAI_KEY,
                    FindingPreview::typed(raw),
                    context_hint,
                    source_kind,
                    file_path,
                    line_number,
                    detected_at_ms,
                    seen_line_ids,
                    out_findings,
                );
            }
        }
    }

    // 5. GitHub Token
    for cap in RE_GITHUB_TOKEN.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let raw = m.as_str();
            if !is_placeholder_value(raw) {
                covered_spans.push((m.start(), m.end()));
                push_finding(
                    &RULE_GITHUB_TOKEN,
                    FindingPreview::typed(raw),
                    context_hint,
                    source_kind,
                    file_path,
                    line_number,
                    detected_at_ms,
                    seen_line_ids,
                    out_findings,
                );
            }
        }
    }

    // 6. Slack Token
    for cap in RE_SLACK_TOKEN.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let raw = m.as_str();
            if !is_placeholder_value(raw) {
                covered_spans.push((m.start(), m.end()));
                push_finding(
                    &RULE_SLACK_TOKEN,
                    FindingPreview::typed(raw),
                    context_hint,
                    source_kind,
                    file_path,
                    line_number,
                    detected_at_ms,
                    seen_line_ids,
                    out_findings,
                );
            }
        }
    }

    // 7. Stripe Live Secret Key
    for cap in RE_STRIPE_LIVE_KEY.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let raw = m.as_str();
            if !is_placeholder_value(raw) {
                covered_spans.push((m.start(), m.end()));
                push_finding(
                    &RULE_STRIPE_KEY,
                    FindingPreview::typed(raw),
                    context_hint,
                    source_kind,
                    file_path,
                    line_number,
                    detected_at_ms,
                    seen_line_ids,
                    out_findings,
                );
            }
        }
    }

    // 8. Google API Key
    for cap in RE_GOOGLE_API_KEY.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            let raw = m.as_str();
            if !is_placeholder_value(raw) {
                covered_spans.push((m.start(), m.end()));
                push_finding(
                    &RULE_GOOGLE_KEY,
                    FindingPreview::typed(raw),
                    context_hint,
                    source_kind,
                    file_path,
                    line_number,
                    detected_at_ms,
                    seen_line_ids,
                    out_findings,
                );
            }
        }
    }

    // 9. PEM Private Key (only keep header, never any key material)
    for cap in RE_PEM_PRIVATE_KEY.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            covered_spans.push((m.start(), m.end()));
            push_finding(
                &RULE_PEM_KEY,
                FindingPreview::unchanged(m.as_str().to_string(), m.as_str()),
                context_hint,
                source_kind,
                file_path,
                line_number,
                detected_at_ms,
                seen_line_ids,
                out_findings,
            );
        }
    }

    // 10. DATABASE_URL with embedded credentials
    for cap in RE_DATABASE_URL_CREDS.captures_iter(text) {
        if let (Some(k), Some(v)) = (cap.get(1), cap.get(2)) {
            let raw_val = v.as_str();
            if !is_placeholder_value(raw_val) {
                covered_spans.push((v.start(), v.end()));
                let scheme = raw_val.split("://").next().unwrap_or("db");
                let masked_preview = format!("{}={}://****", k.as_str(), scheme);
                push_finding(
                    &RULE_DATABASE_URL,
                    FindingPreview::unchanged(masked_preview, raw_val),
                    context_hint,
                    source_kind,
                    file_path,
                    line_number,
                    detected_at_ms,
                    seen_line_ids,
                    out_findings,
                );
            }
        }
    }

    // 11. High-signal .env secret assignments (when not already covered by a specific token rule)
    for cap in RE_ENV_SECRET_ASSIGN.captures_iter(text) {
        if let (Some(k), Some(v)) = (cap.get(1), cap.get(2)) {
            let raw_val = v.as_str();
            if !is_placeholder_value(raw_val)
                && !overlaps_any((v.start(), v.end()), &covered_spans)
            {
                push_finding(
                    &RULE_ENV_ASSIGN,
                    FindingPreview::env_assignment(k.as_str(), raw_val),
                    context_hint,
                    source_kind,
                    file_path,
                    line_number,
                    detected_at_ms,
                    seen_line_ids,
                    out_findings,
                );
            }
        }
    }
}
