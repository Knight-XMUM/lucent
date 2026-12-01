import type { AppErrorPayload } from "../types/monitor";

export interface NormalizedError {
  id: string;
  code: string;
  message: string;
  action: string;
  messageEn: string;
  actionEn: string;
  detail: string;
  timestampMs: number;
}

/**
 * Frontend-only fallback catalog (strictly client/transport codes; backend error copy lives exclusively in Rust `errors.rs`).
 */
export const CLIENT_ERROR_CATALOG: Record<
  string,
  { message: string; action: string; messageEn: string; actionEn: string }
> = {
  ADMIN_HTTP_DISABLED: {
    message: "本地 HTTP 管理接口默认已关闭。",
    action:
      "请直接使用 Lucent 桌面端；如在浏览器开发模式，请以 LUCENT_ENABLE_HTTP_ADMIN=1 启动后端并提供访问令牌。",
    messageEn: "The local HTTP admin API is disabled by default.",
    actionEn:
      "Use the Lucent desktop app directly, or start with LUCENT_ENABLE_HTTP_ADMIN=1 and a Bearer token for browser dev mode.",
  },
  ADMIN_UNAUTHORIZED: {
    message: "管理接口鉴权失败，缺少有效的访问令牌。",
    action:
      "请使用桌面端直接操作；如在浏览器开发模式，请从启动终端复制随机令牌，或设置不少于 32 字符的 LUCENT_ADMIN_TOKEN。",
    messageEn: "Admin API authentication failed: missing or invalid Bearer token.",
    actionEn:
      "Use the desktop app directly, or copy the startup stderr token / set LUCENT_ADMIN_TOKEN (>= 32 chars).",
  },
  ADMIN_ORIGIN_FORBIDDEN: {
    message: "管理请求被拒绝：请求来源不在本机允许列表中。",
    action:
      "请直接使用 Lucent 桌面客户端，或从本地开发地址（localhost:1420）访问。",
    messageEn: "Admin request rejected: Origin is not in the local allowlist.",
    actionEn:
      "Use the Lucent desktop app directly or open from localhost:1420.",
  },
  ROUTER_UNREACHABLE: {
    message: "无法连接到本机 Lucent 本地服务。",
    action: "请确认 Lucent 应用已启动，并检查本机 3425–3435 端口是否可用。",
    messageEn: "Unable to connect to the local Lucent router.",
    actionEn:
      "Make sure Lucent is running and ports 3425–3435 on 127.0.0.1 are reachable.",
  },
  UNKNOWN_ERROR: {
    message: "操作执行失败。",
    action: "请展开技术详情查看原因，或稍后重试。",
    messageEn: "Operation failed.",
    actionEn: "Expand technical details for more context, or try again.",
  },
};

export const TRANSIENT_CONNECTION_ERROR_CODES = new Set<string>([
  "ADMIN_HTTP_DISABLED",
  "ADMIN_UNAUTHORIZED",
  "ADMIN_HOST_FORBIDDEN",
  "ADMIN_ORIGIN_FORBIDDEN",
  "ROUTER_UNREACHABLE",
]);

let errorSeq = 0;

function nextErrorId(): string {
  errorSeq += 1;
  return `err-${Date.now()}-${errorSeq}`;
}

export class MonitorApiError extends Error {
  readonly status: number;
  readonly payload?: AppErrorPayload;

  constructor(message: string, status: number, payload?: AppErrorPayload) {
    super(message);
    this.name = "MonitorApiError";
    this.status = status;
    this.payload = payload;
  }
}

export function isAppErrorPayload(value: unknown): value is AppErrorPayload {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  return (
    typeof record.code === "string" &&
    record.code.trim().length > 0 &&
    typeof record.message === "string"
  );
}

function extractPayloadFields(record: Record<string, unknown>): AppErrorPayload {
  return {
    code: String(record.code ?? "").trim(),
    message: String(record.message ?? "").trim(),
    action: typeof record.action === "string" ? record.action.trim() : "",
    messageEn:
      typeof record.messageEn === "string" ? record.messageEn.trim() : "",
    actionEn: typeof record.actionEn === "string" ? record.actionEn.trim() : "",
    detail: typeof record.detail === "string" ? record.detail.trim() : "",
  };
}

export function parseAppErrorPayload(raw: string): AppErrorPayload | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (isAppErrorPayload(parsed)) {
      return extractPayloadFields(parsed as unknown as Record<string, unknown>);
    }
    if (typeof parsed === "object" && parsed !== null) {
      const nested = (parsed as Record<string, unknown>).error;
      if (isAppErrorPayload(nested)) {
        return extractPayloadFields(nested as unknown as Record<string, unknown>);
      }
    }
  } catch {
    // Not JSON
  }
  return null;
}

function buildFromPayload(
  payload: AppErrorPayload,
  fallbackMessage?: string
): NormalizedError {
  const code = payload.code.trim() || "UNKNOWN_ERROR";
  const catalog = CLIENT_ERROR_CATALOG[code];
  const message =
    payload.message.trim() ||
    catalog?.message ||
    fallbackMessage ||
    CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.message;
  const action =
    payload.action.trim() ||
    catalog?.action ||
    CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.action;
  const messageEn =
    payload.messageEn?.trim() || catalog?.messageEn || message;
  const actionEn = payload.actionEn?.trim() || catalog?.actionEn || action;
  const detail = payload.detail.trim();

  return {
    id: nextErrorId(),
    code,
    message,
    action,
    messageEn,
    actionEn,
    detail,
    timestampMs: Date.now(),
  };
}

function normalizeRawString(
  raw: string,
  fallbackMessage?: string
): NormalizedError {
  const trimmed = raw.trim();
  const parsed = parseAppErrorPayload(trimmed);
  if (parsed) {
    return buildFromPayload(parsed, fallbackMessage);
  }

  if (!trimmed) {
    return {
      id: nextErrorId(),
      code: "UNKNOWN_ERROR",
      message: fallbackMessage || CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.message,
      action: CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.action,
      messageEn: CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.messageEn,
      actionEn: CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.actionEn,
      detail: "",
      timestampMs: Date.now(),
    };
  }

  return {
    id: nextErrorId(),
    code: "BACKEND_ERROR",
    message: trimmed,
    action: "请根据上述提示检查环境状态，或展开技术详情排查后重试。",
    messageEn: trimmed,
    actionEn: "Check the error details above and try again.",
    detail: trimmed,
    timestampMs: Date.now(),
  };
}

export function normalizeError(
  err: unknown,
  fallbackMessage?: string
): NormalizedError {
  if (err instanceof MonitorApiError) {
    if (err.payload) {
      return buildFromPayload(err.payload, fallbackMessage);
    }
    const code =
      err.status === 401
        ? "ADMIN_UNAUTHORIZED"
        : err.status === 403
          ? "ADMIN_ORIGIN_FORBIDDEN"
          : err.status === 404
            ? "ADMIN_HTTP_DISABLED"
            : err.status === 0
              ? "ROUTER_UNREACHABLE"
              : "HTTP_ERROR";
    const catalog = CLIENT_ERROR_CATALOG[code];
    const msg =
      err.message.trim() ||
      catalog?.message ||
      fallbackMessage ||
      "请求失败。";
    return {
      id: nextErrorId(),
      code,
      message: msg,
      action: catalog?.action || "请确认本机 Lucent 服务运行正常后重试。",
      messageEn: catalog?.messageEn || msg,
      actionEn:
        catalog?.actionEn ||
        "Verify the local Lucent service is running and retry.",
      detail: err.message.trim() || `HTTP ${err.status}`,
      timestampMs: Date.now(),
    };
  }

  if (isAppErrorPayload(err)) {
    return buildFromPayload(
      extractPayloadFields(err as unknown as Record<string, unknown>),
      fallbackMessage
    );
  }

  if (typeof err === "string") {
    return normalizeRawString(err, fallbackMessage);
  }

  if (err instanceof Error) {
    const parsed = parseAppErrorPayload(err.message);
    if (parsed) {
      return buildFromPayload(parsed, fallbackMessage);
    }
    const msg = err.message.trim();
    return {
      id: nextErrorId(),
      code:
        err.name && err.name !== "Error"
          ? err.name.toUpperCase()
          : "CLIENT_ERROR",
      message: msg || fallbackMessage || CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.message,
      action: "请检查当前操作条件后重试；若反复出现可复制详情反馈。",
      messageEn: msg || CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.messageEn,
      actionEn: "Verify conditions and retry, or copy details to report.",
      detail: msg || err.toString(),
      timestampMs: Date.now(),
    };
  }

  if (typeof err === "object" && err !== null) {
    const record = err as Record<string, unknown>;
    if (isAppErrorPayload(record.error)) {
      return buildFromPayload(
        extractPayloadFields(record.error as unknown as Record<string, unknown>),
        fallbackMessage
      );
    }
    if (typeof record.message === "string" && record.message.trim().length > 0) {
      const parsed = parseAppErrorPayload(record.message);
      if (parsed) {
        return buildFromPayload(parsed, fallbackMessage);
      }
      const msg = record.message.trim();
      return {
        id: nextErrorId(),
        code:
          typeof record.code === "string" && record.code.trim()
            ? record.code.trim()
            : "BACKEND_ERROR",
        message: msg,
        action:
          typeof record.action === "string" && record.action.trim()
            ? record.action.trim()
            : "请根据提示检查状态后重试。",
        messageEn:
          typeof record.messageEn === "string" && record.messageEn.trim()
            ? record.messageEn.trim()
            : msg,
        actionEn:
          typeof record.actionEn === "string" && record.actionEn.trim()
            ? record.actionEn.trim()
            : "Check the state above and retry.",
        detail:
          typeof record.detail === "string" && record.detail.trim()
            ? record.detail.trim()
            : msg,
        timestampMs: Date.now(),
      };
    }

    let serialized = "";
    try {
      serialized = JSON.stringify(err);
    } catch {
      serialized = String(err);
    }
    return {
      id: nextErrorId(),
      code: "UNKNOWN_ERROR",
      message: fallbackMessage || CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.message,
      action: CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.action,
      messageEn: CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.messageEn,
      actionEn: CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.actionEn,
      detail: serialized,
      timestampMs: Date.now(),
    };
  }

  return {
    id: nextErrorId(),
    code: "UNKNOWN_ERROR",
    message: fallbackMessage || CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.message,
    action: CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.action,
    messageEn: CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.messageEn,
    actionEn: CLIENT_ERROR_CATALOG.UNKNOWN_ERROR.actionEn,
    detail: err === undefined || err === null ? "" : String(err),
    timestampMs: Date.now(),
  };
}

export function resolveErrorCopy(
  err: NormalizedError,
  locale: "zh" | "en"
): { message: string; action: string } {
  if (locale === "en") {
    return {
      message: err.messageEn || err.message,
      action: err.actionEn || err.action,
    };
  }
  return {
    message: err.message,
    action: err.action,
  };
}

export function formatErrorForCopy(
  err: NormalizedError,
  locale: "zh" | "en" = "zh"
): string {
  const { message, action } = resolveErrorCopy(err, locale);
  const isoTime = new Date(err.timestampMs).toISOString();
  const lines = [
    `[Lucent Error] ${err.code}`,
    `Time: ${isoTime}`,
    `Message: ${message}`,
  ];
  if (action) {
    lines.push(`Action: ${action}`);
  }
  if (err.detail) {
    lines.push(`Detail: ${err.detail}`);
  }
  return lines.join("\n");
}
