/// <reference types="vite/client" />
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { AuditReport } from "../types/audit";
import type {
  AppErrorPayload,
  ChainHopAction,
  MonitorSnapshot,
  UpsertProviderInput,
} from "../types/monitor";
import { MonitorApiError, parseAppErrorPayload } from "../utils/errors";

export type StreamStatus = "connecting" | "live" | "reconnecting";

const PROBE_PORTS = [
  3425, 3426, 3427, 3428, 3429, 3430, 3431, 3432, 3433, 3434, 3435,
];
const ADMIN_TOKEN_STORAGE_KEY = "lucent_admin_token";

let resolvedHttpBase: string | null = null;

function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    ("__TAURI_INTERNALS__" in window || "__TAURI__" in window)
  );
}

function getBrowserAdminToken(): string | null {
  if (typeof window !== "undefined") {
    try {
      const stored = window.sessionStorage
        .getItem(ADMIN_TOKEN_STORAGE_KEY)
        ?.trim();
      if (stored) {
        return stored;
      }
    } catch {
      // sessionStorage may be unavailable in restricted contexts
    }
  }

  const envToken =
    typeof import.meta.env?.VITE_LUCENT_ADMIN_TOKEN === "string"
      ? import.meta.env.VITE_LUCENT_ADMIN_TOKEN.trim()
      : "";
  return envToken || null;
}

export function setBrowserAdminToken(token: string): void {
  const trimmed = token.trim();
  if (typeof window !== "undefined") {
    try {
      if (trimmed) {
        window.sessionStorage.setItem(ADMIN_TOKEN_STORAGE_KEY, trimmed);
      } else {
        window.sessionStorage.removeItem(ADMIN_TOKEN_STORAGE_KEY);
      }
    } catch {
      // Ignore storage failures
    }
  }
  resolvedHttpBase = null;
}

function buildAdminHeaders(extra?: HeadersInit): Headers {
  const headers = new Headers(extra);
  const token = getBrowserAdminToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  return headers;
}

function buildHttpApiError(status: number, bodyText?: string): MonitorApiError {
  const parsed = bodyText ? parseAppErrorPayload(bodyText) : null;
  if (parsed) {
    return new MonitorApiError(parsed.message, status, parsed);
  }

  const trimmed = bodyText?.trim() ?? "";
  let payload: AppErrorPayload;
  if (status === 401) {
    payload = {
      code: "ADMIN_UNAUTHORIZED",
      message: "管理接口鉴权失败：缺少有效的访问令牌。",
      action:
        "桌面端请直接使用本地应用；浏览器开发模式请在启动终端复制随机令牌，或设置不少于 32 字符的 LUCENT_ADMIN_TOKEN（并通过 VITE_LUCENT_ADMIN_TOKEN 或 sessionStorage lucent_admin_token 传入）。",
      detail: trimmed || "HTTP 401 Unauthorized",
    };
  } else if (status === 403) {
    payload = {
      code: "ADMIN_ORIGIN_FORBIDDEN",
      message: "管理请求被拒绝：请求来源或主机名不在本机允许列表中。",
      action:
        "请直接使用 Lucent 桌面客户端，或通过本机回环地址（127.0.0.1 / localhost）访问。",
      detail: trimmed || "HTTP 403 Forbidden",
    };
  } else if (status === 404) {
    payload = {
      code: "ADMIN_HTTP_DISABLED",
      message: "本地 HTTP 管理接口未开启。",
      action:
        "桌面端默认关闭 HTTP /_monitor/*（改用本地通道）；如需浏览器开发模式，请设置 LUCENT_ENABLE_HTTP_ADMIN=1 后启动。",
      detail: trimmed || "HTTP 404 Not Found",
    };
  } else {
    payload = {
      code: "HTTP_ERROR",
      message: trimmed || `本地接口请求失败（状态码 ${status}）。`,
      action: "请确认 Lucent 后台服务正常运行后重试。",
      detail: trimmed || `HTTP ${status}`,
    };
  }

  return new MonitorApiError(payload.message, status, payload);
}

function isMonitorSnapshotPayload(
  value: unknown
): value is MonitorSnapshot {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Partial<MonitorSnapshot>;
  return (
    typeof candidate.listenAddr === "string" &&
    Array.isArray(candidate.providers)
  );
}

async function resolveMonitorHttpBase(): Promise<string> {
  if (resolvedHttpBase) {
    return resolvedHttpBase;
  }

  let rejectedStatus: number | null = null;
  let rejectedBody = "";

  for (const port of PROBE_PORTS) {
    const candidate = `http://127.0.0.1:${port}`;
    try {
      const res = await fetch(`${candidate}/_monitor/snapshot`, {
        method: "GET",
        headers: buildAdminHeaders({ Accept: "application/json" }),
      });
      if (!res.ok) {
        const text = await res.text().catch(() => "");
        if (res.status === 401 || res.status === 403) {
          rejectedStatus = res.status;
          rejectedBody = text;
        } else if (res.status === 404 && rejectedStatus === null) {
          rejectedStatus = 404;
          rejectedBody = text;
        }
        continue;
      }
      const data: unknown = await res.json();
      if (isMonitorSnapshotPayload(data)) {
        resolvedHttpBase = candidate;
        return candidate;
      }
    } catch {
      // Try next loopback port
    }
  }

  if (rejectedStatus !== null) {
    throw buildHttpApiError(rejectedStatus, rejectedBody);
  }

  throw new MonitorApiError(
    "无法连接到本机 Lucent 本地服务（127.0.0.1:3425..3435）。",
    0,
    {
      code: "ROUTER_UNREACHABLE",
      message: "无法连接到本机 Lucent 本地服务。",
      action: "请确认 Lucent 应用已启动，并检查本机 3425–3435 端口是否可用。",
      detail: "Local Lucent router not reachable on 127.0.0.1:3425..3435",
    }
  );
}

async function fetchJson<T>(path: string, options?: RequestInit): Promise<T> {
  const base = await resolveMonitorHttpBase();
  const headers = buildAdminHeaders(options?.headers);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  let response: Response;
  try {
    response = await fetch(`${base}${path}`, {
      ...options,
      headers,
    });
  } catch (err) {
    resolvedHttpBase = null;
    throw err;
  }

  if (!response.ok) {
    if (
      response.status === 401 ||
      response.status === 403 ||
      response.status === 404
    ) {
      resolvedHttpBase = null;
    }
    const bodyText = await response.text().catch(() => "");
    throw buildHttpApiError(response.status, bodyText || response.statusText);
  }

  if (response.status === 204) {
    return null as T;
  }

  const text = await response.text();
  if (!text.trim()) {
    return null as T;
  }

  return JSON.parse(text) as T;
}

export async function getMonitorSnapshot(): Promise<MonitorSnapshot> {
  if (isTauriRuntime()) {
    return invoke<MonitorSnapshot>("get_monitor_snapshot");
  }
  return fetchJson<MonitorSnapshot>("/_monitor/snapshot", { method: "GET" });
}

export function subscribeMonitorSnapshots(
  onSnapshot: (snapshot: MonitorSnapshot) => void,
  onStatus?: (status: StreamStatus) => void,
  onError?: (err: unknown) => void
): () => void {
  let disposed = false;

  if (isTauriRuntime()) {
    let unlisten: UnlistenFn | null = null;
    onStatus?.("connecting");

    void (async () => {
      try {
        const stop = await listen<MonitorSnapshot>(
          "monitor://snapshot",
          (event) => {
            if (disposed) return;
            onStatus?.("live");
            onSnapshot(event.payload);
          }
        );
        if (disposed) {
          stop();
          return;
        }
        unlisten = stop;

        const initial = await getMonitorSnapshot();
        if (!disposed) {
          onStatus?.("live");
          onSnapshot(initial);
        }
      } catch {
        if (!disposed) {
          onStatus?.("reconnecting");
        }
      }
    })();

    return () => {
      disposed = true;
      if (unlisten) {
        unlisten();
        unlisten = null;
      }
    };
  }

  let activeController: AbortController | null = null;
  let reconnectTimer: number | null = null;

  const scheduleReconnect = (delayMs: number) => {
    if (disposed) return;
    if (reconnectTimer !== null) {
      window.clearTimeout(reconnectTimer);
    }
    reconnectTimer = window.setTimeout(() => {
      reconnectTimer = null;
      void connectSse();
    }, delayMs);
  };

  const connectSse = async () => {
    if (disposed) return;
    onStatus?.("connecting");

    let base: string;
    try {
      base = await resolveMonitorHttpBase();
    } catch (err) {
      if (!disposed) {
        if (
          err instanceof MonitorApiError &&
          (err.status === 401 || err.status === 403 || err.status === 404)
        ) {
          onError?.(err);
        }
        onStatus?.("reconnecting");
        scheduleReconnect(2000);
      }
      return;
    }

    if (disposed) return;

    const controller = new AbortController();
    activeController = controller;

    try {
      const response = await fetch(`${base}/_monitor/events`, {
        method: "GET",
        headers: buildAdminHeaders({ Accept: "text/event-stream" }),
        cache: "no-store",
        signal: controller.signal,
      });

      if (!response.ok) {
        const bodyText = await response.text().catch(() => "");
        resolvedHttpBase = null;
        if (
          response.status === 401 ||
          response.status === 403 ||
          response.status === 404
        ) {
          onError?.(buildHttpApiError(response.status, bodyText));
        }
        if (!disposed) {
          onStatus?.("reconnecting");
          scheduleReconnect(
            response.status === 401 ||
              response.status === 403 ||
              response.status === 404
              ? 3000
              : 1500
          );
        }
        return;
      }

      if (!response.body) {
        throw new Error("SSE response body stream is unavailable");
      }

      onStatus?.("live");

      const reader = response.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffer = "";
      let eventName = "";
      let dataLines: string[] = [];

      const dispatchFrame = () => {
        if (dataLines.length === 0) {
          eventName = "";
          return;
        }
        const rawData = dataLines.join("\n");
        const currentEvent = eventName || "message";
        eventName = "";
        dataLines = [];

        if (
          currentEvent === "snapshot" ||
          currentEvent === "message"
        ) {
          try {
            const parsed: unknown = JSON.parse(rawData);
            if (isMonitorSnapshotPayload(parsed)) {
              onStatus?.("live");
              onSnapshot(parsed);
            }
          } catch {
            // Ignore malformed SSE frame
          }
        }
      };

      const processLine = (rawLine: string) => {
        const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
        if (line === "") {
          dispatchFrame();
          return;
        }
        if (line.startsWith(":")) {
          return;
        }
        const colonIdx = line.indexOf(":");
        const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
        let value = colonIdx === -1 ? "" : line.slice(colonIdx + 1);
        if (value.startsWith(" ")) {
          value = value.slice(1);
        }
        if (field === "event") {
          eventName = value;
        } else if (field === "data") {
          dataLines.push(value);
        }
      };

      try {
        while (!disposed) {
          const { done, value } = await reader.read();
          if (done) {
            buffer += decoder.decode();
            break;
          }
          buffer += decoder.decode(value, { stream: true });
          let nlIdx = buffer.indexOf("\n");
          while (nlIdx !== -1) {
            const line = buffer.slice(0, nlIdx);
            buffer = buffer.slice(nlIdx + 1);
            processLine(line);
            nlIdx = buffer.indexOf("\n");
          }
        }
        if (buffer.length > 0) {
          processLine(buffer);
        }
        dispatchFrame();
      } finally {
        reader.releaseLock();
      }

      if (!disposed) {
        resolvedHttpBase = null;
        onStatus?.("reconnecting");
        scheduleReconnect(1500);
      }
    } catch (err) {
      if (disposed || (err instanceof DOMException && err.name === "AbortError")) {
        return;
      }
      resolvedHttpBase = null;
      onStatus?.("reconnecting");
      scheduleReconnect(1500);
    } finally {
      if (activeController === controller) {
        activeController = null;
      }
    }
  };

  void connectSse();

  return () => {
    disposed = true;
    if (reconnectTimer !== null) {
      window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (activeController) {
      activeController.abort();
      activeController = null;
    }
  };
}

export async function upsertProvider(
  input: UpsertProviderInput
): Promise<MonitorSnapshot> {
  if (isTauriRuntime()) {
    return invoke<MonitorSnapshot>("upsert_provider", { input });
  }
  return fetchJson<MonitorSnapshot>("/_monitor/providers", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function deleteProvider(slug: string): Promise<MonitorSnapshot> {
  if (isTauriRuntime()) {
    return invoke<MonitorSnapshot>("delete_provider", { slug });
  }
  return fetchJson<MonitorSnapshot>(
    `/_monitor/providers/${encodeURIComponent(slug)}`,
    { method: "DELETE" }
  );
}

export async function setDefaultProvider(
  slug: string
): Promise<MonitorSnapshot> {
  if (isTauriRuntime()) {
    return invoke<MonitorSnapshot>("set_default_provider", { slug });
  }
  return fetchJson<MonitorSnapshot>(
    `/_monitor/providers/${encodeURIComponent(slug)}/default`,
    { method: "POST" }
  );
}

export async function setProcessStopped(
  pid: number,
  stopped: boolean
): Promise<MonitorSnapshot> {
  if (isTauriRuntime()) {
    return invoke<MonitorSnapshot>("set_process_stopped", { pid, stopped });
  }
  return fetchJson<MonitorSnapshot>("/_monitor/process/stop", {
    method: "POST",
    body: JSON.stringify({ pid, stopped }),
  });
}

export async function clearTrafficRecords(): Promise<MonitorSnapshot> {
  if (isTauriRuntime()) {
    return invoke<MonitorSnapshot>("clear_traffic_records");
  }
  return fetchJson<MonitorSnapshot>("/_monitor/traffic/clear", {
    method: "POST",
  });
}

export async function controlChainHop(
  action: ChainHopAction
): Promise<MonitorSnapshot> {
  if (isTauriRuntime()) {
    return invoke<MonitorSnapshot>("control_chain_hop", { action });
  }
  return fetchJson<MonitorSnapshot>("/_monitor/hop/control", {
    method: "POST",
    body: JSON.stringify(action),
  });
}

export async function setBurstFuseConfig(
  thresholdMb: number,
  autoFreeze: boolean,
  autoResumeSecs?: number
): Promise<MonitorSnapshot> {
  const payload =
    autoResumeSecs !== undefined
      ? { thresholdMb, autoFreeze, autoResumeSecs }
      : { thresholdMb, autoFreeze };

  if (isTauriRuntime()) {
    return invoke<MonitorSnapshot>("set_burst_fuse_config", payload);
  }
  return fetchJson<MonitorSnapshot>("/_monitor/fuse/config", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function probeDockerConnections(
  containerIds?: string[]
): Promise<MonitorSnapshot> {
  const payload =
    containerIds !== undefined ? { containerIds } : {};

  if (isTauriRuntime()) {
    return invoke<MonitorSnapshot>("probe_docker_connections", payload);
  }
  return fetchJson<MonitorSnapshot>("/_monitor/docker/probe", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function runInitialAudit(
  days?: number,
  workspacePaths?: string[]
): Promise<AuditReport> {
  const payload: { days?: number; workspacePaths?: string[] } = {};
  if (days !== undefined) {
    payload.days = days;
  }
  if (workspacePaths !== undefined) {
    payload.workspacePaths = workspacePaths;
  }

  if (isTauriRuntime()) {
    return invoke<AuditReport>("run_initial_audit", payload);
  }
  return fetchJson<AuditReport>("/_monitor/audit/run", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function getLatestAuditReport(): Promise<AuditReport | null> {
  if (isTauriRuntime()) {
    return invoke<AuditReport | null>("get_latest_audit_report");
  }
  return fetchJson<AuditReport | null>("/_monitor/audit/latest", {
    method: "GET",
  });
}

export async function dismissAuditFinding(
  findingId: string
): Promise<AuditReport | null> {
  if (isTauriRuntime()) {
    return invoke<AuditReport | null>("dismiss_audit_finding", { findingId });
  }
  return fetchJson<AuditReport | null>("/_monitor/audit/dismiss", {
    method: "POST",
    body: JSON.stringify({ findingId }),
  });
}
