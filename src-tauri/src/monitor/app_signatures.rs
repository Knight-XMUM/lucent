use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AppCategory {
    DesktopApp,
    CliAgent,
    Ide,
    LocalModelService,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppSignature {
    pub id: &'static str,
    pub display_name: &'static str,
    pub category: AppCategory,
    /// macOS `CFBundleIdentifier` values (case-insensitive exact or prefix match).
    pub bundle_ids: &'static [&'static str],
    /// macOS `.app` bundle directory names (lowercase, without `.app`, e.g. `"lm studio"`).
    pub mac_app_bundles: &'static [&'static str],
    /// Exact or helper-prefix executable names (lowercase, without `.exe`).
    pub exact_exe_names: &'static [&'static str],
    /// Multi-word/token-bounded prefix names allowed for Electron/helper subprocesses
    /// (e.g. `"lm studio"` matches `"lm studio helper (renderer)"`, `"cursor"` matches `"cursor helper"`).
    pub helper_prefixes: &'static [&'static str],
    /// Interpreter CLI package path markers (e.g. `"@openai/codex"`, `"@google/gemini-cli"`)
    /// or exact script basenames (without `.js`/`.mjs`/`.cjs`/`.ts`/`.py`).
    pub cli_packages: &'static [&'static str],
    pub cli_script_basenames: &'static [&'static str],
    /// Python `-m <module>` root module names (exact or `<module>.*`).
    pub python_modules: &'static [&'static str],
}

/// Data-driven AI software signature table.
/// Adding support for a new AI desktop app, IDE, CLI agent, or local model server only requires adding one entry here.
pub const APP_SIGNATURES: &[AppSignature] = &[
    AppSignature {
        id: "app:ollama",
        display_name: "Ollama",
        category: AppCategory::LocalModelService,
        bundle_ids: &["com.electron.ollama", "com.ollama.ollama"],
        mac_app_bundles: &["ollama"],
        exact_exe_names: &["ollama", "ollama app", "ollama_llama_server"],
        helper_prefixes: &["ollama"],
        cli_packages: &[],
        cli_script_basenames: &[],
        python_modules: &[],
    },
    AppSignature {
        id: "app:lmstudio",
        display_name: "LM Studio",
        category: AppCategory::LocalModelService,
        bundle_ids: &["ai.elementlabs.lmstudio"],
        mac_app_bundles: &["lm studio"],
        exact_exe_names: &["lm studio", "lmstudio", "lms"],
        helper_prefixes: &["lm studio", "lmstudio"],
        cli_packages: &["@lmstudio/lms"],
        cli_script_basenames: &["lms"],
        python_modules: &[],
    },
    AppSignature {
        id: "app:chatgpt",
        display_name: "ChatGPT",
        category: AppCategory::DesktopApp,
        bundle_ids: &["com.openai.chat"],
        mac_app_bundles: &["chatgpt"],
        exact_exe_names: &["chatgpt"],
        helper_prefixes: &["chatgpt"],
        cli_packages: &[],
        cli_script_basenames: &[],
        python_modules: &[],
    },
    AppSignature {
        id: "app:claude",
        display_name: "Claude",
        category: AppCategory::DesktopApp,
        bundle_ids: &["com.anthropic.claudefordesktop"],
        mac_app_bundles: &["claude"],
        exact_exe_names: &["claude", "claude-code"],
        helper_prefixes: &["claude"],
        cli_packages: &["@anthropic-ai/claude-code"],
        cli_script_basenames: &["claude", "claude-code"],
        python_modules: &[],
    },
    AppSignature {
        id: "app:cursor",
        display_name: "Cursor",
        category: AppCategory::Ide,
        bundle_ids: &["com.todesktop.230313mzl4w4u92", "com.cursor.cursor"],
        mac_app_bundles: &["cursor"],
        exact_exe_names: &["cursor"],
        helper_prefixes: &["cursor"],
        cli_packages: &[],
        cli_script_basenames: &[],
        python_modules: &[],
    },
    AppSignature {
        id: "app:gemini-cli",
        display_name: "Gemini CLI",
        category: AppCategory::CliAgent,
        bundle_ids: &[],
        mac_app_bundles: &[],
        exact_exe_names: &["gemini-cli"],
        helper_prefixes: &[],
        cli_packages: &["@google/gemini-cli"],
        cli_script_basenames: &["gemini", "gemini-cli"],
        python_modules: &[],
    },
    AppSignature {
        id: "app:gemini",
        display_name: "Gemini (Antigravity)",
        category: AppCategory::DesktopApp,
        bundle_ids: &["com.google.antigravity", "com.google.gemini"],
        mac_app_bundles: &["gemini", "antigravity"],
        exact_exe_names: &["gemini", "agy", "antigravity"],
        helper_prefixes: &["antigravity", "gemini"],
        cli_packages: &[],
        cli_script_basenames: &[],
        python_modules: &[],
    },
    AppSignature {
        id: "app:codex",
        display_name: "Codex",
        category: AppCategory::CliAgent,
        bundle_ids: &["com.openai.codex"],
        mac_app_bundles: &["codex"],
        exact_exe_names: &["codex"],
        helper_prefixes: &["codex"],
        cli_packages: &["@openai/codex"],
        cli_script_basenames: &["codex"],
        python_modules: &[],
    },
    AppSignature {
        id: "app:aider",
        display_name: "Aider",
        category: AppCategory::CliAgent,
        bundle_ids: &[],
        mac_app_bundles: &[],
        exact_exe_names: &["aider"],
        helper_prefixes: &[],
        cli_packages: &["aider-chat"],
        cli_script_basenames: &["aider"],
        python_modules: &["aider"],
    },
    AppSignature {
        id: "app:deepseek-harness",
        display_name: "DeepSeek Harness",
        category: AppCategory::DesktopApp,
        bundle_ids: &["com.deepseek.chat", "com.deepseek.harness"],
        mac_app_bundles: &["deepseek", "deepseek harness"],
        exact_exe_names: &["deepseek", "deepseek harness", "dsh"],
        helper_prefixes: &["deepseek"],
        cli_packages: &[],
        cli_script_basenames: &["deepseek", "dsh"],
        python_modules: &[],
    },
    AppSignature {
        id: "app:windsurf",
        display_name: "Windsurf",
        category: AppCategory::Ide,
        bundle_ids: &["com.exafunction.windsurf"],
        mac_app_bundles: &["windsurf"],
        exact_exe_names: &["windsurf"],
        helper_prefixes: &["windsurf"],
        cli_packages: &[],
        cli_script_basenames: &[],
        python_modules: &[],
    },
    AppSignature {
        id: "app:zed",
        display_name: "Zed",
        category: AppCategory::Ide,
        bundle_ids: &["dev.zed.zed", "dev.zed.zed-preview"],
        mac_app_bundles: &["zed", "zed preview"],
        exact_exe_names: &["zed", "zed-editor"],
        helper_prefixes: &["zed "],
        cli_packages: &[],
        cli_script_basenames: &[],
        python_modules: &[],
    },
    AppSignature {
        id: "app:trae",
        display_name: "Trae",
        category: AppCategory::Ide,
        bundle_ids: &["com.trae.app", "com.bytedance.trae"],
        mac_app_bundles: &["trae", "trae cn"],
        exact_exe_names: &["trae"],
        helper_prefixes: &["trae"],
        cli_packages: &[],
        cli_script_basenames: &[],
        python_modules: &[],
    },
    AppSignature {
        id: "app:kiro",
        display_name: "Kiro",
        category: AppCategory::Ide,
        bundle_ids: &["dev.kiro.desktop", "com.aws.kiro"],
        mac_app_bundles: &["kiro"],
        exact_exe_names: &["kiro", "kiro-cli"],
        helper_prefixes: &["kiro"],
        cli_packages: &[],
        cli_script_basenames: &["kiro", "kiro-cli"],
        python_modules: &[],
    },
    AppSignature {
        id: "app:magpie",
        display_name: "Magpie",
        category: AppCategory::DesktopApp,
        bundle_ids: &[],
        mac_app_bundles: &["magpie"],
        exact_exe_names: &["magpie", "magpie-bun"],
        helper_prefixes: &["magpie"],
        cli_packages: &[],
        cli_script_basenames: &["magpie"],
        python_modules: &[],
    },
    AppSignature {
        id: "app:doubao",
        display_name: "Doubao",
        category: AppCategory::DesktopApp,
        bundle_ids: &["com.bytedance.doubao", "com.bot.doubao"],
        mac_app_bundles: &["doubao"],
        exact_exe_names: &["doubao", "doubaoime"],
        helper_prefixes: &["doubao"],
        cli_packages: &[],
        cli_script_basenames: &[],
        python_modules: &[],
    },
    AppSignature {
        id: "app:kimi",
        display_name: "Kimi",
        category: AppCategory::DesktopApp,
        bundle_ids: &["com.moonshot.kimi"],
        mac_app_bundles: &["kimi"],
        exact_exe_names: &["kimi", "kimi-cli"],
        helper_prefixes: &["kimi"],
        cli_packages: &[],
        cli_script_basenames: &["kimi"],
        python_modules: &["kimi_cli"],
    },
    AppSignature {
        id: "app:qwen",
        display_name: "Qwen",
        category: AppCategory::CliAgent,
        bundle_ids: &["com.alibaba.qwen"],
        mac_app_bundles: &["qwen"],
        exact_exe_names: &["qwen", "qwen-code"],
        helper_prefixes: &["qwen"],
        cli_packages: &["@qwen-code/qwen-code"],
        cli_script_basenames: &["qwen", "qwen-code"],
        python_modules: &[],
    },
    AppSignature {
        id: "app:cherry-studio",
        display_name: "Cherry Studio",
        category: AppCategory::DesktopApp,
        bundle_ids: &["com.kangfenmao.cherrystudio"],
        mac_app_bundles: &["cherry studio"],
        exact_exe_names: &["cherry studio", "cherry-studio"],
        helper_prefixes: &["cherry studio", "cherry-studio"],
        cli_packages: &[],
        cli_script_basenames: &[],
        python_modules: &[],
    },
    AppSignature {
        id: "app:chatbox",
        display_name: "Chatbox",
        category: AppCategory::DesktopApp,
        bundle_ids: &["xyz.chatboxapp.app"],
        mac_app_bundles: &["chatbox"],
        exact_exe_names: &["chatbox"],
        helper_prefixes: &["chatbox"],
        cli_packages: &[],
        cli_script_basenames: &[],
        python_modules: &[],
    },
    AppSignature {
        id: "app:jan",
        display_name: "Jan",
        category: AppCategory::LocalModelService,
        bundle_ids: &["jan.ai.app"],
        mac_app_bundles: &["jan"],
        exact_exe_names: &["jan"],
        helper_prefixes: &["jan helper"],
        cli_packages: &[],
        cli_script_basenames: &[],
        python_modules: &[],
    },
    AppSignature {
        id: "app:open-webui",
        display_name: "Open WebUI",
        category: AppCategory::LocalModelService,
        bundle_ids: &[],
        mac_app_bundles: &[],
        exact_exe_names: &["open-webui"],
        helper_prefixes: &[],
        cli_packages: &["open-webui"],
        cli_script_basenames: &["open-webui"],
        python_modules: &["open_webui"],
    },
    AppSignature {
        id: "app:vllm",
        display_name: "vLLM",
        category: AppCategory::LocalModelService,
        bundle_ids: &[],
        mac_app_bundles: &[],
        exact_exe_names: &["vllm"],
        helper_prefixes: &[],
        cli_packages: &[],
        cli_script_basenames: &["vllm"],
        python_modules: &["vllm"],
    },
    AppSignature {
        id: "app:litellm",
        display_name: "LiteLLM",
        category: AppCategory::LocalModelService,
        bundle_ids: &[],
        mac_app_bundles: &[],
        exact_exe_names: &["litellm"],
        helper_prefixes: &[],
        cli_packages: &[],
        cli_script_basenames: &["litellm"],
        python_modules: &["litellm"],
    },
];

static BUNDLE_ID_CACHE: LazyLock<RwLock<HashMap<PathBuf, Option<String>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

/// Layered, data-driven process recognition:
/// 1. macOS `.app` bundle `CFBundleIdentifier` (from `Info.plist`) or `.app` bundle directory name.
/// 2. Exact / word-boundary executable name (taking precedence over CLI arguments so `ollama run deepseek-r1` -> Ollama!).
/// 3. Script interpreter (`node`/`bun`/`deno`/`python*`/`uv`/`npx`) target script path, npm package, or Python `-m` module.
pub fn match_process_signature(
    proc_name: &str,
    exe_path: &str,
    cmd_args: &[String],
) -> Option<&'static AppSignature> {
    // Layer 1a: macOS .app Info.plist CFBundleIdentifier (cached per bundle path)
    if let Some(bundle_root) = extract_mac_app_bundle_root(exe_path) {
        if let Some(bundle_id) = read_cached_bundle_id(&bundle_root) {
            let lower_bid = bundle_id.to_ascii_lowercase();
            if let Some(sig) = APP_SIGNATURES.iter().find(|sig| {
                sig.bundle_ids
                    .iter()
                    .any(|&pat| lower_bid == pat || lower_bid.starts_with(&format!("{}.", pat)))
            }) {
                return Some(sig);
            }
        }
        // Layer 1b: macOS .app bundle directory name (e.g. "/Applications/LM Studio.app/...")
        if let Some(bundle_name) = bundle_root
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|s| s.strip_suffix(".app").or_else(|| s.strip_suffix(".APP")))
        {
            let lower_bundle = bundle_name.to_ascii_lowercase();
            if let Some(sig) = APP_SIGNATURES
                .iter()
                .find(|sig| sig.mac_app_bundles.contains(&lower_bundle.as_str()))
            {
                return Some(sig);
            }
        }
    }

    // Also check if cmd_args[0] points inside a macOS .app bundle when exe_path is empty (e.g. unit tests)
    if exe_path.is_empty() {
        if let Some(arg0) = cmd_args.first() {
            if let Some(bundle_root) = extract_mac_app_bundle_root(arg0) {
                if let Some(bundle_name) = bundle_root
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|s| s.strip_suffix(".app").or_else(|| s.strip_suffix(".APP")))
                {
                    let lower_bundle = bundle_name.to_ascii_lowercase();
                    if let Some(sig) = APP_SIGNATURES
                        .iter()
                        .find(|sig| sig.mac_app_bundles.contains(&lower_bundle.as_str()))
                    {
                        return Some(sig);
                    }
                }
            }
        }
    }

    // Layer 2: Exact / word-boundary executable name (proc_name + basename of exe_path)
    let norm_proc = normalize_exe_name(proc_name);
    let norm_exe = Path::new(exe_path)
        .file_name()
        .and_then(|n| n.to_str())
        .map(normalize_exe_name)
        .unwrap_or_default();

    for candidate in [&norm_proc, &norm_exe] {
        if candidate.is_empty() {
            continue;
        }
        if let Some(sig) = match_by_exe_name(candidate) {
            return Some(sig);
        }
    }

    // Layer 3: Interpreter-launched CLI agents (ONLY when process is a known JS/Python/package runtime)
    let runtime = classify_interpreter(&norm_proc).or_else(|| classify_interpreter(&norm_exe));
    if let Some(rt) = runtime {
        if let Some(sig) = match_interpreter_cli(rt, cmd_args) {
            return Some(sig);
        }
    }

    None
}

/// Backward-compatible wrapper mapping `(name, full_or_summary_cmd)` -> `(group_id, display_name)`.
pub fn classify_canonical_app(name: &str, cmd: &str) -> Option<(String, String)> {
    let args: Vec<String> = if cmd.trim().is_empty() {
        Vec::new()
    } else {
        cmd.split_whitespace().map(|s| s.to_string()).collect()
    };
    let exe_hint = if cmd.starts_with('/') || cmd.contains(".app/") {
        args.first().map(|s| s.as_str()).unwrap_or("")
    } else {
        ""
    };
    match_process_signature(name, exe_hint, &args)
        .map(|sig| (sig.id.to_string(), sig.display_name.to_string()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterpreterKind {
    JsRuntime,
    Python,
    PackageRunner,
}

fn classify_interpreter(norm_name: &str) -> Option<InterpreterKind> {
    if matches!(norm_name, "node" | "nodejs" | "bun" | "deno" | "tsx" | "ts-node") {
        return Some(InterpreterKind::JsRuntime);
    }
    if norm_name == "python"
        || norm_name == "python3"
        || norm_name == "pypy3"
        || norm_name
            .strip_prefix("python3.")
            .map(|ver| !ver.is_empty() && ver.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false)
    {
        return Some(InterpreterKind::Python);
    }
    if matches!(norm_name, "npx" | "uv" | "uvx" | "pnpm" | "yarn") {
        return Some(InterpreterKind::PackageRunner);
    }
    None
}

fn normalize_exe_name(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    trimmed
        .strip_suffix(".exe")
        .unwrap_or(&trimmed)
        .trim()
        .to_string()
}

fn match_by_exe_name(candidate: &str) -> Option<&'static AppSignature> {
    // Pass 1: exact executable name match (highest precision)
    if let Some(sig) = APP_SIGNATURES
        .iter()
        .find(|sig| sig.exact_exe_names.contains(&candidate))
    {
        return Some(sig);
    }

    // Pass 2: word-boundary helper prefix match (e.g. "lm studio helper (renderer)", "cursor helper", "deepseek harness helper")
    APP_SIGNATURES.iter().find(|sig| {
        sig.helper_prefixes.iter().any(|&prefix| {
            if candidate == prefix {
                return true;
            }
            if let Some(rest) = candidate.strip_prefix(prefix) {
                if prefix.ends_with(' ') {
                    return !rest.is_empty();
                }
                matches!(
                    rest.as_bytes().first(),
                    Some(b' ' | b'-' | b'_' | b'(' | b'.')
                )
            } else {
                false
            }
        })
    })
}

fn match_interpreter_cli(
    runtime: InterpreterKind,
    cmd_args: &[String],
) -> Option<&'static AppSignature> {
    if cmd_args.is_empty() {
        return None;
    }

    // Determine where arguments start: if arg0 looks like the interpreter itself (or path to it), skip arg0.
    let start_idx = cmd_args
        .first()
        .and_then(|a0| Path::new(a0).file_name().and_then(|n| n.to_str()))
        .map(normalize_exe_name)
        .and_then(|n| classify_interpreter(&n))
        .map(|_| 1)
        .unwrap_or(0);

    let args = &cmd_args[start_idx..];

    match runtime {
        InterpreterKind::Python => {
            let mut idx = 0;
            while idx < args.len() {
                let arg = args[idx].as_str();
                if arg == "-m" {
                    let module = args.get(idx + 1)?.trim().to_ascii_lowercase();
                    return match_python_module(&module);
                }
                if let Some(inline_mod) = arg.strip_prefix("-m") {
                    if !inline_mod.is_empty() {
                        return match_python_module(&inline_mod.to_ascii_lowercase());
                    }
                }
                if arg == "-c" || arg == "-" {
                    return None;
                }
                if matches!(arg, "-W" | "-X") {
                    idx += 2;
                    continue;
                }
                if arg.starts_with('-') {
                    idx += 1;
                    continue;
                }
                // First positional arg is the Python script path
                return match_cli_target_path(arg);
            }
            None
        }
        InterpreterKind::JsRuntime => {
            let mut idx = 0;
            while idx < args.len() {
                let arg = args[idx].as_str();
                if matches!(arg, "-e" | "--eval" | "-p" | "--print") {
                    return None;
                }
                if matches!(
                    arg,
                    "-r" | "--require" | "--loader" | "--import" | "-C" | "--conditions" | "--env-file"
                ) {
                    idx += 2;
                    continue;
                }
                if arg.starts_with('-') {
                    idx += 1;
                    continue;
                }
                // First positional arg is the JS/TS entrypoint script path
                return match_cli_target_path(arg);
            }
            None
        }
        InterpreterKind::PackageRunner => {
            let mut idx = 0;
            while idx < args.len() {
                let arg = args[idx].as_str();
                if matches!(arg, "run" | "tool" | "exec" | "dlx" | "-y" | "--yes") {
                    idx += 1;
                    continue;
                }
                if matches!(arg, "--from" | "-p" | "--package") {
                    if let Some(pkg) = args.get(idx + 1) {
                        if let Some(sig) = match_cli_target_path(pkg) {
                            return Some(sig);
                        }
                    }
                    idx += 2;
                    continue;
                }
                if arg.starts_with('-') {
                    idx += 1;
                    continue;
                }
                return match_cli_target_path(arg);
            }
            None
        }
    }
}

fn match_python_module(module_lower: &str) -> Option<&'static AppSignature> {
    APP_SIGNATURES.iter().find(|sig| {
        sig.python_modules.iter().any(|&m| {
            module_lower == m || module_lower.starts_with(&format!("{}.", m))
        })
    })
}

fn match_cli_target_path(target: &str) -> Option<&'static AppSignature> {
    let normalized = target.replace('\\', "/").to_ascii_lowercase();

    // Strip optional npm version suffix (e.g. "@openai/codex@latest" or "aider-chat==0.50")
    let pkg_clean = strip_version_spec(&normalized);

    // 1. Check scoped/named package path markers (e.g. "/@openai/codex/", "@google/gemini-cli", "/node_modules/@anthropic-ai/claude-code/")
    if let Some(sig) = APP_SIGNATURES.iter().find(|sig| {
        sig.cli_packages.iter().any(|&pkg| {
            pkg_clean == pkg
                || normalized.contains(&format!("/{}/", pkg))
                || normalized.ends_with(&format!("/{}", pkg))
                || normalized.contains(&format!("/{}@", pkg))
        })
    }) {
        return Some(sig);
    }

    // 2. Check exact script basename (stripped of common script extensions)
    let file_name = normalized.rsplit('/').next().unwrap_or(&normalized);
    let stem = strip_script_extension(file_name);

    APP_SIGNATURES
        .iter()
        .find(|sig| sig.cli_script_basenames.contains(&stem))
}

fn strip_version_spec(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix('@') {
        // Scoped npm package: @scope/name@version -> keep @scope/name
        if let Some(slash) = rest.find('/') {
            let after_slash = &rest[slash + 1..];
            if let Some(at_rel) = after_slash.find('@') {
                return &s[..1 + slash + 1 + at_rel];
            }
        }
        return s;
    }
    s.split(&['@', '='][..]).next().unwrap_or(s)
}

fn strip_script_extension(file_name: &str) -> &str {
    for ext in [".js", ".mjs", ".cjs", ".ts", ".mts", ".py", ".sh", ".exe", ".cmd"] {
        if let Some(stem) = file_name.strip_suffix(ext) {
            return stem;
        }
    }
    file_name
}

/// Extract the outermost `.../<Name>.app` path prefix from an executable path (e.g.
/// `/Applications/LM Studio.app/Contents/Frameworks/LM Studio Helper.app/Contents/MacOS/LM Studio Helper`
/// returns `/Applications/LM Studio.app` so helper subprocesses resolve to the parent desktop app!).
pub fn extract_mac_app_bundle_root(path_str: &str) -> Option<PathBuf> {
    if path_str.is_empty() {
        return None;
    }
    let normalized = path_str.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let idx = lower.find(".app/")?;
    Some(PathBuf::from(&normalized[..idx + 4]))
}

fn read_cached_bundle_id(bundle_root: &Path) -> Option<String> {
    if let Ok(guard) = BUNDLE_ID_CACHE.read() {
        if let Some(cached) = guard.get(bundle_root) {
            return cached.clone();
        }
    }

    let parsed = parse_cf_bundle_identifier(&bundle_root.join("Contents").join("Info.plist"));
    if let Ok(mut guard) = BUNDLE_ID_CACHE.write() {
        guard.insert(bundle_root.to_path_buf(), parsed.clone());
    }
    parsed
}

/// Fast, dependency-free XML `Info.plist` reader for `CFBundleIdentifier`.
/// Silently returns `None` for missing or binary plists (Layer 1b `.app` bundle name handles fallback).
pub fn parse_cf_bundle_identifier(plist_path: &Path) -> Option<String> {
    let raw = fs::read_to_string(plist_path).ok()?;
    let key_marker = "<key>CFBundleIdentifier</key>";
    let pos = raw.find(key_marker)?;
    let after_key = &raw[pos + key_marker.len()..];
    let str_start = after_key.find("<string>")? + "<string>".len();
    let rest = &after_key[str_start..];
    let str_end = rest.find("</string>")?;
    let value = rest[..str_end].trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_app_signature_table_55_positive_and_negative_cases() {
        struct Case {
            label: &'static str,
            proc_name: &'static str,
            exe_path: &'static str,
            cmd: &'static [&'static str],
            expected: Option<(&'static str, &'static str)>,
        }

        const LONG_NVM_CODEX: &str = "/Users/developer/.nvm/versions/node/v22.14.0/lib/node_modules/@openai/codex/dist/bin/codex.js";
        const LONG_NVM_GEMINI: &str = "/Users/developer/.nvm/versions/node/v22.14.0/lib/node_modules/@google/gemini-cli/dist/index.js";
        const LONG_NVM_CLAUDE: &str = "/Users/developer/.nvm/versions/node/v22.14.0/lib/node_modules/@anthropic-ai/claude-code/cli.js";

        let cases: &[Case] = &[
            // --- Crucial regression cases from user audit ---
            Case {
                label: "ollama running deepseek model must classify as Ollama, NOT DeepSeek",
                proc_name: "ollama",
                exe_path: "/opt/homebrew/bin/ollama",
                cmd: &["ollama", "run", "deepseek-r1:7b"],
                expected: Some(("app:ollama", "Ollama")),
            },
            Case {
                label: "ollama serve with deepseek env/arg stays Ollama",
                proc_name: "ollama",
                exe_path: "/usr/local/bin/ollama",
                cmd: &["ollama", "pull", "deepseek-coder-v2"],
                expected: Some(("app:ollama", "Ollama")),
            },
            Case {
                label: "node running /bin/gemini -> Gemini CLI",
                proc_name: "node",
                exe_path: "/opt/homebrew/bin/node",
                cmd: &["node", "/opt/homebrew/bin/gemini"],
                expected: Some(("app:gemini-cli", "Gemini CLI")),
            },
            Case {
                label: "node running long nvm @google/gemini-cli (>120 chars) -> Gemini CLI",
                proc_name: "node",
                exe_path: "/Users/developer/.nvm/versions/node/v22.14.0/bin/node",
                cmd: &["node", "--no-warnings", LONG_NVM_GEMINI, "--prompt", "hello"],
                expected: Some(("app:gemini-cli", "Gemini CLI")),
            },
            Case {
                label: "node running long nvm @openai/codex (>120 chars) -> Codex",
                proc_name: "node",
                exe_path: "/Users/developer/.nvm/versions/node/v22.14.0/bin/node",
                cmd: &["node", LONG_NVM_CODEX],
                expected: Some(("app:codex", "Codex")),
            },
            Case {
                label: "node running long nvm @anthropic-ai/claude-code -> Claude",
                proc_name: "node",
                exe_path: "/Users/developer/.nvm/versions/node/v22.14.0/bin/node",
                cmd: &["node", "--max-old-space-size=4096", LONG_NVM_CLAUDE],
                expected: Some(("app:claude", "Claude")),
            },
            Case {
                label: "python3.12 -m aider -> Aider",
                proc_name: "python3.12",
                exe_path: "/opt/homebrew/bin/python3.12",
                cmd: &["python3.12", "-m", "aider", "--model", "claude-3-5-sonnet"],
                expected: Some(("app:aider", "Aider")),
            },
            Case {
                label: "python3 -u -m aider.main -> Aider",
                proc_name: "python3",
                exe_path: "/usr/bin/python3",
                cmd: &["python3", "-u", "-m", "aider.main"],
                expected: Some(("app:aider", "Aider")),
            },
            Case {
                label: "LM Studio macOS app (with space in name)",
                proc_name: "LM Studio",
                exe_path: "/MockApps/LM Studio.app/Contents/MacOS/LM Studio",
                cmd: &["/MockApps/LM Studio.app/Contents/MacOS/LM Studio"],
                expected: Some(("app:lmstudio", "LM Studio")),
            },
            Case {
                label: "LM Studio Helper (Renderer)",
                proc_name: "LM Studio Helper (Renderer)",
                exe_path: "/MockApps/LM Studio.app/Contents/Frameworks/LM Studio Helper (Renderer).app/Contents/MacOS/LM Studio Helper (Renderer)",
                cmd: &[],
                expected: Some(("app:lmstudio", "LM Studio")),
            },
            Case {
                label: "ChatGPT macOS Desktop app",
                proc_name: "ChatGPT",
                exe_path: "/MockApps/ChatGPT.app/Contents/MacOS/ChatGPT",
                cmd: &["/MockApps/ChatGPT.app/Contents/MacOS/ChatGPT"],
                expected: Some(("app:chatgpt", "ChatGPT")),
            },
            Case {
                label: "ChatGPT Helper",
                proc_name: "ChatGPT Helper",
                exe_path: "/MockApps/ChatGPT.app/Contents/XPCServices/ChatGPT Helper",
                cmd: &[],
                expected: Some(("app:chatgpt", "ChatGPT")),
            },
            // --- Positive Desktop / IDE / CLI / Local Model samples ---
            Case {
                label: "Claude Desktop app",
                proc_name: "Claude",
                exe_path: "/MockApps/Claude.app/Contents/MacOS/Claude",
                cmd: &[],
                expected: Some(("app:claude", "Claude")),
            },
            Case {
                label: "Claude CLI binary",
                proc_name: "claude",
                exe_path: "/usr/local/bin/claude",
                cmd: &["claude", "--dangerously-skip-permissions"],
                expected: Some(("app:claude", "Claude")),
            },
            Case {
                label: "Cursor IDE main",
                proc_name: "Cursor",
                exe_path: "/MockApps/Cursor.app/Contents/MacOS/Cursor",
                cmd: &[],
                expected: Some(("app:cursor", "Cursor")),
            },
            Case {
                label: "Cursor Helper (Plugin)",
                proc_name: "Cursor Helper (Plugin)",
                exe_path: "/MockApps/Cursor.app/Contents/Frameworks/Cursor Helper (Plugin).app/Contents/MacOS/Cursor Helper (Plugin)",
                cmd: &[],
                expected: Some(("app:cursor", "Cursor")),
            },
            Case {
                label: "Gemini Antigravity agy helper",
                proc_name: "agy",
                exe_path: "/MockApps/Gemini.app/Contents/Helpers/agy",
                cmd: &["/MockApps/Gemini.app/Contents/Helpers/agy"],
                expected: Some(("app:gemini", "Gemini (Antigravity)")),
            },
            Case {
                label: "DeepSeek Harness Helper",
                proc_name: "DeepSeek Harness Helper",
                exe_path: "",
                cmd: &[],
                expected: Some(("app:deepseek-harness", "DeepSeek Harness")),
            },
            Case {
                label: "Magpie bun process",
                proc_name: "magpie-bun",
                exe_path: "",
                cmd: &[],
                expected: Some(("app:magpie", "Magpie")),
            },
            Case {
                label: "Doubao IME",
                proc_name: "DoubaoIme",
                exe_path: "",
                cmd: &[],
                expected: Some(("app:doubao", "Doubao")),
            },
            Case {
                label: "Windsurf IDE",
                proc_name: "Windsurf",
                exe_path: "/MockApps/Windsurf.app/Contents/MacOS/Windsurf",
                cmd: &[],
                expected: Some(("app:windsurf", "Windsurf")),
            },
            Case {
                label: "Zed editor",
                proc_name: "zed",
                exe_path: "/MockApps/Zed.app/Contents/MacOS/zed",
                cmd: &[],
                expected: Some(("app:zed", "Zed")),
            },
            Case {
                label: "Trae IDE",
                proc_name: "Trae",
                exe_path: "/MockApps/Trae.app/Contents/MacOS/Trae",
                cmd: &[],
                expected: Some(("app:trae", "Trae")),
            },
            Case {
                label: "Kiro IDE",
                proc_name: "Kiro",
                exe_path: "/MockApps/Kiro.app/Contents/MacOS/Kiro",
                cmd: &[],
                expected: Some(("app:kiro", "Kiro")),
            },
            Case {
                label: "Kimi desktop",
                proc_name: "Kimi",
                exe_path: "/MockApps/Kimi.app/Contents/MacOS/Kimi",
                cmd: &[],
                expected: Some(("app:kimi", "Kimi")),
            },
            Case {
                label: "Qwen CLI via node",
                proc_name: "node",
                exe_path: "/opt/homebrew/bin/node",
                cmd: &["node", "/usr/local/lib/node_modules/@qwen-code/qwen-code/dist/cli.js"],
                expected: Some(("app:qwen", "Qwen")),
            },
            Case {
                label: "Cherry Studio",
                proc_name: "Cherry Studio",
                exe_path: "/MockApps/Cherry Studio.app/Contents/MacOS/Cherry Studio",
                cmd: &[],
                expected: Some(("app:cherry-studio", "Cherry Studio")),
            },
            Case {
                label: "Chatbox",
                proc_name: "Chatbox",
                exe_path: "/MockApps/Chatbox.app/Contents/MacOS/Chatbox",
                cmd: &[],
                expected: Some(("app:chatbox", "Chatbox")),
            },
            Case {
                label: "Jan local model app",
                proc_name: "Jan",
                exe_path: "/MockApps/Jan.app/Contents/MacOS/Jan",
                cmd: &[],
                expected: Some(("app:jan", "Jan")),
            },
            Case {
                label: "vLLM via python -m",
                proc_name: "python3",
                exe_path: "/usr/bin/python3",
                cmd: &["python3", "-m", "vllm.entrypoints.openai.api_server", "--model", "qwen"],
                expected: Some(("app:vllm", "vLLM")),
            },
            Case {
                label: "LiteLLM via python -m",
                proc_name: "python3.11",
                exe_path: "/usr/bin/python3.11",
                cmd: &["python3.11", "-m", "litellm", "--port", "4000"],
                expected: Some(("app:litellm", "LiteLLM")),
            },
            Case {
                label: "Open WebUI via python script",
                proc_name: "python3",
                exe_path: "/venv/bin/python3",
                cmd: &["/venv/bin/python3", "/venv/bin/open-webui", "serve"],
                expected: Some(("app:open-webui", "Open WebUI")),
            },
            Case {
                label: "npx @openai/codex",
                proc_name: "npx",
                exe_path: "/opt/homebrew/bin/npx",
                cmd: &["npx", "-y", "@openai/codex@latest"],
                expected: Some(("app:codex", "Codex")),
            },
            Case {
                label: "uvx aider-chat",
                proc_name: "uvx",
                exe_path: "/opt/homebrew/bin/uvx",
                cmd: &["uvx", "--from", "aider-chat", "aider"],
                expected: Some(("app:aider", "Aider")),
            },
            Case {
                label: "Windows ChatGPT.exe",
                proc_name: "ChatGPT.exe",
                exe_path: r"C:\Program Files\ChatGPT\ChatGPT.exe",
                cmd: &[],
                expected: Some(("app:chatgpt", "ChatGPT")),
            },
            Case {
                label: "Windows LM Studio.exe",
                proc_name: "LM Studio.exe",
                exe_path: r"C:\Users\dev\AppData\Local\LM-Studio\LM Studio.exe",
                cmd: &[],
                expected: Some(("app:lmstudio", "LM Studio")),
            },
            // --- Crucial NEGATIVE cases (must NOT false-positive!) ---
            Case {
                label: "vim editing claude-notes.md is NOT Claude",
                proc_name: "vim",
                exe_path: "/usr/bin/vim",
                cmd: &["vim", "claude-notes.md"],
                expected: None,
            },
            Case {
                label: "python3 sync_jan_report.py is NOT Jan",
                proc_name: "python3",
                exe_path: "/usr/bin/python3",
                cmd: &["python3", "sync_jan_report.py"],
                expected: None,
            },
            Case {
                label: "cat deepseek_benchmark.json is NOT DeepSeek",
                proc_name: "cat",
                exe_path: "/bin/cat",
                cmd: &["cat", "/tmp/deepseek_benchmark.json"],
                expected: None,
            },
            Case {
                label: "rg searching for cursor in repo is NOT Cursor",
                proc_name: "rg",
                exe_path: "/opt/homebrew/bin/rg",
                cmd: &["rg", "cursor", "/Users/dev/project"],
                expected: None,
            },
            Case {
                label: "git log mentioning claude & gemini is NOT AI",
                proc_name: "git",
                exe_path: "/usr/bin/git",
                cmd: &["git", "commit", "-m", "fix claude and gemini integration"],
                expected: None,
            },
            Case {
                label: "less reading aider_guide.md is NOT Aider",
                proc_name: "less",
                exe_path: "/usr/bin/less",
                cmd: &["less", "aider_guide.md"],
                expected: None,
            },
            Case {
                label: "process name containing 'zed' substring (synchronized) is NOT Zed",
                proc_name: "synchronized",
                exe_path: "/usr/local/bin/synchronized",
                cmd: &["synchronized", "--daemon"],
                expected: None,
            },
            Case {
                label: "process name containing 'jan' substring (janitor) is NOT Jan",
                proc_name: "janitor",
                exe_path: "/usr/local/bin/janitor",
                cmd: &["janitor", "--clean"],
                expected: None,
            },
            Case {
                label: "process name containing 'trae' substring (extrae) is NOT Trae",
                proc_name: "extrae-trace",
                exe_path: "/usr/local/bin/extrae-trace",
                cmd: &["extrae-trace"],
                expected: None,
            },
            Case {
                label: "process name containing 'dsh' substring (dashboard) is NOT DeepSeek",
                proc_name: "dshboard",
                exe_path: "/usr/local/bin/dshboard",
                cmd: &["dshboard"],
                expected: None,
            },
            Case {
                label: "process name containing 'cherry' substring (cherry-pick-bot) is NOT Cherry Studio",
                proc_name: "cherry-pick-bot",
                exe_path: "/usr/local/bin/cherry-pick-bot",
                cmd: &["cherry-pick-bot"],
                expected: None,
            },
            Case {
                label: "process name containing 'cline' substring (decline-daemon) is NOT Cline",
                proc_name: "decline-daemon",
                exe_path: "/usr/local/bin/decline-daemon",
                cmd: &["decline-daemon"],
                expected: None,
            },
            Case {
                label: "node running user's own app in ~/claude-project/server.js is NOT Claude",
                proc_name: "node",
                exe_path: "/opt/homebrew/bin/node",
                cmd: &["node", "/Users/dev/claude-project/server.js"],
                expected: None,
            },
            Case {
                label: "node -e inline script mentioning openai/codex is NOT Codex",
                proc_name: "node",
                exe_path: "/opt/homebrew/bin/node",
                cmd: &["node", "-e", "console.log('codex gemini claude')"],
                expected: None,
            },
            Case {
                label: "python3 -c inline code mentioning aider is NOT Aider",
                proc_name: "python3",
                exe_path: "/usr/bin/python3",
                cmd: &["python3", "-c", "print('aider vllm litellm')"],
                expected: None,
            },
            Case {
                label: "python3 running unrelated script with --tag claude arg is NOT Claude",
                proc_name: "python3",
                exe_path: "/usr/bin/python3",
                cmd: &["python3", "train_model.py", "--compare", "claude", "deepseek"],
                expected: None,
            },
            Case {
                label: "curl hitting unrelated URL with gemini in path is NOT Gemini",
                proc_name: "curl",
                exe_path: "/usr/bin/curl",
                cmd: &["curl", "https://example.com/blog/gemini-review"],
                expected: None,
            },
            Case {
                label: "Slack desktop app is NOT AI",
                proc_name: "Slack",
                exe_path: "/Applications/Slack.app/Contents/MacOS/Slack",
                cmd: &[],
                expected: None,
            },
            Case {
                label: "VS Code Code Helper (Plugin) without AI match returns None (deferred to destination-based fallback)",
                proc_name: "Code Helper (Plugin)",
                exe_path: "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)",
                cmd: &[],
                expected: None,
            },
        ];

        assert!(cases.len() >= 50, "expected >= 50 test samples, got {}", cases.len());
        for case in cases {
            let cmd_vec: Vec<String> = case.cmd.iter().map(|s| s.to_string()).collect();
            let got = match_process_signature(case.proc_name, case.exe_path, &cmd_vec)
                .map(|s| (s.id, s.display_name));
            assert_eq!(got, case.expected, "Failed case: {}", case.label);
        }
    }

    #[test]
    fn test_parse_cf_bundle_identifier_from_info_plist() {
        let dir = std::env::temp_dir().join(format!(
            "lucent-plist-test-{}.app/Contents",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let plist = dir.join("Info.plist");
        fs::write(
            &plist,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>RenamedBinary</string>
    <key>CFBundleIdentifier</key>
    <string>com.openai.chat</string>
</dict>
</plist>"#,
        )
        .unwrap();

        assert_eq!(
            parse_cf_bundle_identifier(&plist).as_deref(),
            Some("com.openai.chat")
        );

        // Even if the executable & .app folder are renamed, CFBundleIdentifier still identifies ChatGPT!
        let exe_in_renamed_app = dir
            .join("MacOS")
            .join("RenamedBinary")
            .to_string_lossy()
            .to_string();
        let matched = match_process_signature("RenamedBinary", &exe_in_renamed_app, &[]);
        assert_eq!(matched.map(|s| (s.id, s.display_name)), Some(("app:chatgpt", "ChatGPT")));

        if let Some(app_dir) = dir.parent() {
            let _ = fs::remove_dir_all(app_dir);
        }
    }
}
