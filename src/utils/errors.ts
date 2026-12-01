import type { AppErrorPayload } from "../types/monitor.ts";

export interface NormalizedError {
  id: string;
  code: string;
  message: string;
  action: string;
  detail: string;
  timestampMs: number;
}

export const ERROR_CATALOG: Record<
  string,
  { message: string; action: string }
> = {
  PROC_UNSUPPORTED_PLATFORM: {
    message: "当前系统暂不支持暂停或恢复本地进程。",
    action: "如需拦截请求，请改用本地路由的 403 阻断，或暂停对应的 Docker 容器。",
  },
  PROC_INVALID_PID: {
    message: "目标进程编号无效，无法执行操作。",
    action: "请刷新页面后重试。",
  },
  PROC_NOT_FOUND: {
    message: "目标进程已退出或不存在。",
    action: "无需额外操作，稍后列表会自动更新。",
  },
  PROC_UNTRACKED: {
    message: "该进程不在 Lucent 当前的监控列表里，已拒绝操作。",
    action: "为了系统安全，Lucent 只允许操作正在监控中的 AI 程序进程。",
  },
  PROC_PID_REUSED: {
    message: "原进程已退出且进程编号已被系统复用，已取消操作。",
    action: "为避免误操作其他程序，请刷新列表确认最新进程。",
  },
  PROC_PROTECTED_SYSTEM: {
    message: "该进程属于系统核心组件或 Lucent 自身运行环境，禁止暂停。",
    action: "出于安全保护，Lucent 禁止暂停系统核心进程及启动它的桌面/终端环境。",
  },
  PROC_UID_MISMATCH: {
    message: "该进程属于其他系统账户，当前无权操作。",
    action: "Lucent 只能操作当前登录用户启动的进程。",
  },
  PROC_NOT_STOPPED: {
    message: "该进程当前已在正常运行，无需恢复。",
    action: "请刷新界面查看最新状态。",
  },
  PROC_SIGNAL_FAILED: {
    message: "进程控制操作失败，系统拒绝了本次请求。",
    action: "请确认进程仍在运行且当前用户拥有操作权限，然后重试。",
  },
  DOCKER_NOT_INSTALLED: {
    message: "本机未找到 Docker 客户端，无法执行容器操作。",
    action: "请先安装并启动 Docker Desktop 或 OrbStack，或将 docker 加入系统 PATH。",
  },
  DOCKER_DAEMON_UNAVAILABLE: {
    message: "Docker 服务当前没有运行，无法操作容器。",
    action: "请先打开 Docker Desktop 或 OrbStack，待服务就绪后再试。",
  },
  DOCKER_TIMEOUT: {
    message: "Docker 响应超时，操作未能在限定时间内完成。",
    action: "请检查 Docker Desktop / OrbStack 是否卡顿或正在启动，稍后重试。",
  },
  DOCKER_CONTAINER_NOT_FOUND: {
    message: "目标容器已停止或不在当前活跃列表中。",
    action: "请刷新列表确认容器状态后再试。",
  },
  DOCKER_INVALID_TARGET: {
    message: "目标容器标识或网络名称格式无效。",
    action: "请刷新页面后重新选择容器。",
  },
  DOCKER_ACTION_FAILED: {
    message: "Docker 容器操作失败。",
    action: "请展开下方技术详情查看 Docker 返回原因，并确认容器状态正常。",
  },
  PROVIDER_INVALID_SLUG: {
    message: "服务商路径标识（Slug）不能为空。",
    action: "请填写字母、数字或连字符组成的标识（例如 openai、deepseek）。",
  },
  PROVIDER_SELF_LOOP: {
    message: "服务商上游地址指向了 Lucent 自己的本地路由端口，会造成无限循环转发。",
    action: "请将上游地址修改为真实的服务商域名或本地模型端口（如 11434）。",
  },
  PROVIDER_INVALID_URL: {
    message: "服务商上游地址格式不正确。",
    action: "请输入以 http:// 或 https:// 开头的完整地址（例如 https://api.openai.com）。",
  },
  PROVIDER_NOT_FOUND: {
    message: "未找到对应的已启用服务商。",
    action: "请在 Providers 页面确认路径标识（Slug）是否正确。",
  },
  PROVIDER_NO_DEFAULT: {
    message: "当前没有可用的默认服务商配置。",
    action: "请在 Providers 页面添加一个服务商并设为默认。",
  },
  PROVIDER_SAVE_FAILED: {
    message: "保存服务商配置失败。",
    action: "请检查表单输入是否正确后重试。",
  },
  UPSTREAM_TIMEOUT: {
    message: "连接上游 AI 服务超时。",
    action: "请检查网络连接、系统代理设置或稍后重试。",
  },
  UPSTREAM_DNS_FAILED: {
    message: "无法解析上游服务商域名。",
    action: "请检查网络连通性、DNS 配置或上游地址拼写是否正确。",
  },
  UPSTREAM_TLS_ERROR: {
    message: "与上游服务建立加密连接失败（证书校验或握手异常）。",
    action: "请检查系统时间是否正确，或确认上游地址与代理证书配置正常。",
  },
  UPSTREAM_CONN_REFUSED: {
    message: "上游服务拒绝连接。",
    action: "请确认目标服务（如本地 Ollama 或代理服务）已启动且端口正确。",
  },
  UPSTREAM_REQUEST_FAILED: {
    message: "无法连接到上游 AI 服务。",
    action: "请检查网络连接、系统代理或服务商上游地址配置后重试。",
  },
  PROXY_TARGET_BLOCKED: {
    message: "该服务商当前处于阻断状态，请求已被拦截。",
    action: "请在链路控制面板点击「恢复放行」解除阻断。",
  },
  PROXY_SECRET_BLOCKED: {
    message: "请求正文中检测到敏感凭据模式，已被安全拦截。",
    action: "请移除正文中的密钥内容，或在 Providers 页面关闭该服务商的 Block on Secret 开关。",
  },
  PROXY_HEADER_DISABLED: {
    message: "不支持通过自定义请求头转发到任意外部地址。",
    action: "请先在 Providers 页面登记服务商，再使用对应的 /p/<slug> 本地地址。",
  },
  PROXY_HOST_FORBIDDEN: {
    message: "请求主机名不在本机允许范围内。",
    action: "请使用 127.0.0.1、localhost 或 host.docker.internal 访问 Lucent 本地路由。",
  },
  ADMIN_HTTP_DISABLED: {
    message: "本地 HTTP 管理接口默认已关闭。",
    action: "请直接使用 Lucent 桌面端；如在浏览器开发模式，请以 LUCENT_ENABLE_HTTP_ADMIN=1 启动后端并提供访问令牌。",
  },
  ADMIN_UNAUTHORIZED: {
    message: "管理接口鉴权失败，缺少有效的访问令牌。",
    action: "请使用桌面端直接操作；如在浏览器开发模式，请从启动终端复制随机令牌，或设置不少于 32 字符的 LUCENT_ADMIN_TOKEN。",
  },
  ADMIN_HOST_FORBIDDEN: {
    message: "管理请求被拒绝：请求主机名不是本机回环地址。",
    action: "请仅通过 127.0.0.1 或 localhost 访问本地管理接口。",
  },
  ADMIN_ORIGIN_FORBIDDEN: {
    message: "管理请求被拒绝：请求来源不在本机允许列表中。",
    action: "请直接使用 Lucent 桌面客户端，或从本地开发地址（localhost:1420）访问。",
  },
  ROUTER_UNREACHABLE: {
    message: "无法连接到本机 Lucent 本地服务。",
    action: "请确认 Lucent 应用已启动，并检查本机 3425–3435 端口是否可用。",
  },
  INTERNAL_ERROR: {
    message: "后台处理请求时出现异常。",
    action: "请稍后重试；若反复出现，可点击「复制详情」反馈问题。",
  },
  UNKNOWN_ERROR: {
    message: "操作执行失败。",
    action: "请展开技术详情查看原因，或稍后重试。",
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

export function parseAppErrorPayload(raw: string): AppErrorPayload | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (isAppErrorPayload(parsed)) {
      const record = parsed as unknown as Record<string, unknown>;
      return {
        code: parsed.code.trim(),
        message: parsed.message.trim(),
        action: typeof record.action === "string" ? record.action.trim() : "",
        detail: typeof record.detail === "string" ? record.detail.trim() : "",
      };
    }
    if (typeof parsed === "object" && parsed !== null) {
      const nested = (parsed as Record<string, unknown>).error;
      if (isAppErrorPayload(nested)) {
        const record = nested as unknown as Record<string, unknown>;
        return {
          code: nested.code.trim(),
          message: nested.message.trim(),
          action:
            typeof record.action === "string" ? record.action.trim() : "",
          detail:
            typeof record.detail === "string" ? record.detail.trim() : "",
        };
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
  const catalog = ERROR_CATALOG[code];
  const message =
    payload.message.trim() ||
    catalog?.message ||
    fallbackMessage ||
    ERROR_CATALOG.UNKNOWN_ERROR.message;
  const action =
    payload.action.trim() ||
    catalog?.action ||
    ERROR_CATALOG.UNKNOWN_ERROR.action;
  const detail = payload.detail.trim();

  return {
    id: nextErrorId(),
    code,
    message,
    action,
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
      message: fallbackMessage || ERROR_CATALOG.UNKNOWN_ERROR.message,
      action: ERROR_CATALOG.UNKNOWN_ERROR.action,
      detail: "",
      timestampMs: Date.now(),
    };
  }

  return {
    id: nextErrorId(),
    code: "BACKEND_ERROR",
    message: trimmed,
    action: "请根据上述提示检查环境状态，或展开技术详情排查后重试。",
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
    const catalog = ERROR_CATALOG[code];
    return {
      id: nextErrorId(),
      code,
      message: err.message.trim() || catalog?.message || fallbackMessage || "请求失败。",
      action: catalog?.action || "请确认本机 Lucent 服务运行正常后重试。",
      detail: err.message.trim() || `HTTP ${err.status}`,
      timestampMs: Date.now(),
    };
  }

  if (isAppErrorPayload(err)) {
    const record = err as unknown as Record<string, unknown>;
    return buildFromPayload(
      {
        code: err.code,
        message: err.message,
        action: typeof record.action === "string" ? record.action : "",
        detail: typeof record.detail === "string" ? record.detail : "",
      },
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
      code: err.name && err.name !== "Error" ? err.name.toUpperCase() : "CLIENT_ERROR",
      message: msg || fallbackMessage || ERROR_CATALOG.UNKNOWN_ERROR.message,
      action: "请检查当前操作条件后重试；若反复出现可复制详情反馈。",
      detail: msg || err.toString(),
      timestampMs: Date.now(),
    };
  }

  if (typeof err === "object" && err !== null) {
    const record = err as Record<string, unknown>;
    if (isAppErrorPayload(record.error)) {
      return buildFromPayload(record.error, fallbackMessage);
    }
    if (typeof record.message === "string" && record.message.trim().length > 0) {
      const parsed = parseAppErrorPayload(record.message);
      if (parsed) {
        return buildFromPayload(parsed, fallbackMessage);
      }
      return {
        id: nextErrorId(),
        code:
          typeof record.code === "string" && record.code.trim()
            ? record.code.trim()
            : "BACKEND_ERROR",
        message: record.message.trim(),
        action:
          typeof record.action === "string" && record.action.trim()
            ? record.action.trim()
            : "请根据提示检查状态后重试。",
        detail:
          typeof record.detail === "string" && record.detail.trim()
            ? record.detail.trim()
            : record.message.trim(),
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
      message: fallbackMessage || ERROR_CATALOG.UNKNOWN_ERROR.message,
      action: ERROR_CATALOG.UNKNOWN_ERROR.action,
      detail: serialized,
      timestampMs: Date.now(),
    };
  }

  return {
    id: nextErrorId(),
    code: "UNKNOWN_ERROR",
    message: fallbackMessage || ERROR_CATALOG.UNKNOWN_ERROR.message,
    action: ERROR_CATALOG.UNKNOWN_ERROR.action,
    detail: err === undefined || err === null ? "" : String(err),
    timestampMs: Date.now(),
  };
}

export function formatErrorForCopy(err: NormalizedError): string {
  const isoTime = new Date(err.timestampMs).toISOString();
  const lines = [
    `[Lucent Error] ${err.code}`,
    `Time: ${isoTime}`,
    `Message: ${err.message}`,
  ];
  if (err.action) {
    lines.push(`Action: ${err.action}`);
  }
  if (err.detail) {
    lines.push(`Detail: ${err.detail}`);
  }
  return lines.join("\n");
}
