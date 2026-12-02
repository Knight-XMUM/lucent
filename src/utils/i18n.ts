import type {
  AuditFindingCategory,
  AuditSeverity,
  AuditSourceKind,
} from "../types/audit";

export type Locale = "zh" | "en";

const LOCALE_STORAGE_KEY = "lucent_ui_locale";

export function detectInitialLocale(): Locale {
  if (typeof window !== "undefined") {
    try {
      const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY);
      if (saved === "zh" || saved === "en") {
        return saved;
      }
    } catch {
      // localStorage unavailable
    }
    const navLang = (window.navigator?.language || "").toLowerCase();
    if (navLang && !navLang.startsWith("zh")) {
      return "en";
    }
  }
  return "zh";
}

export function saveLocale(locale: Locale): void {
  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
    } catch {
      // Ignore storage errors
    }
  }
}

export function formatAuditSourceKind(
  kind: AuditSourceKind,
  locale: Locale
): string {
  const isEn = locale === "en";
  switch (kind) {
    case "claudeCodeSession":
      return isEn ? "Claude Code Session" : "Claude Code 会话";
    case "codexSession":
      return isEn ? "Codex Session" : "Codex 会话";
    case "claudeMcpConfig":
      return isEn ? "Claude MCP Config" : "Claude MCP 配置";
    case "projectMcpConfig":
      return isEn ? "Project .mcp.json" : "项目 .mcp.json";
    case "cursorMcpConfig":
      return isEn ? "Cursor MCP Config" : "Cursor MCP 配置";
  }
}

export function formatAuditCategory(
  category: AuditFindingCategory,
  locale: Locale
): string {
  const isEn = locale === "en";
  switch (category) {
    case "sessionSecretLeak":
      return isEn ? "Session Secret Leak" : "会话密钥泄露";
    case "mcpUnpinnedVersion":
      return isEn ? "Unpinned MCP Version" : "MCP 版本未锁定";
    case "mcpBroadPermission":
      return isEn ? "Broad MCP Permission" : "MCP 权限过宽";
    case "mcpUnknownSource":
      return isEn ? "Unknown MCP Source" : "未知 MCP 来源";
  }
}

export function formatAuditSeverity(
  severity: AuditSeverity,
  locale: Locale
): string {
  const isEn = locale === "en";
  switch (severity) {
    case "high":
      return isEn ? "HIGH" : "高危";
    case "medium":
      return isEn ? "MEDIUM" : "中危";
    case "low":
      return isEn ? "LOW" : "低危";
  }
}

export function formatAuditContextHint(
  contextHint: string,
  locale: Locale
): string {
  const trimmed = contextHint.trim();
  if (!trimmed) return "";
  const isEn = locale === "en";
  switch (trimmed) {
    case "tool_result":
      return isEn ? "tool_result (Tool Output)" : "tool_result（工具输出）";
    case "tool_output":
      return isEn ? "tool_output (Tool Output)" : "tool_output（工具输出）";
    case "user_message":
      return isEn ? "user_message (User Prompt)" : "user_message（用户输入）";
    case "assistant_message":
      return isEn
        ? "assistant_message (Assistant)"
        : "assistant_message（助手输出）";
    default:
      return trimmed;
  }
}

export function formatPollInterval(pollIntervalMs: number): string {
  if (!Number.isFinite(pollIntervalMs) || pollIntervalMs <= 0) {
    return "--";
  }
  if (pollIntervalMs < 1000) {
    return `${Math.round(pollIntervalMs)}ms`;
  }
  const secs = pollIntervalMs / 1000;
  return Number.isInteger(secs) ? `${secs}s` : `${secs.toFixed(1)}s`;
}

export function formatSocketProbeBackend(
  backend: string,
  locale: Locale
): string {
  const trimmed = backend.trim();
  if (!trimmed) {
    return locale === "en" ? "unknown" : "未知";
  }
  return trimmed;
}
