/// <reference types="vite/client" />
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  ChainHopAction,
  MonitorSnapshot,
  UpsertProviderInput,
} from "../types/monitor";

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

function formatHttpAdminError(status: number, bodyText?: string): string {
  if (status === 401 || status === 403 || status === 404) {
    const suffix = bodyText?.trim() ? ` (${bodyText.trim()})` : "";
    return `Monitor HTTP API unavailable (${status}): desktop mode disables HTTP /_monitor/* by default (Tauri uses native IPC). Browser dev mode requires starting Lucent with LUCENT_ENABLE_HTTP_ADMIN=1 and a valid Bearer token (VITE_LUCENT_ADMIN_TOKEN or sessionStorage "lucent_admin_token").${suffix}`;
  }
  return `Monitor API error (${status}): ${bodyText?.trim() || "Request failed"}`;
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

  for (const port of PROBE_PORTS) {
    const candidate = `http://127.0.0.1:${port}`;
    try {
      const res = await fetch(`${candidate}/_monitor/snapshot`, {
        method: "GET",
        headers: buildAdminHeaders({ Accept: "application/json" }),
      });
      if (!res.ok) {
        if (res.status === 401 || res.status === 403) {
          rejectedStatus = res.status;
        } else if (res.status === 404 && rejectedStatus === null) {
          rejectedStatus = 404;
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
    throw new Error(formatHttpAdminError(rejectedStatus));
  }

  throw new Error(
    "Local Lucent router not reachable on 127.0.0.1:3425..3435"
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
    throw new Error(
      formatHttpAdminError(response.status, bodyText || response.statusText)
    );
  }

  return (await response.json()) as T;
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
  onError?: (message: string) => void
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
        if (err instanceof Error && err.message.includes("LUCENT_ENABLE_HTTP_ADMIN=1")) {
          onError?.(err.message);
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
          onError?.(formatHttpAdminError(response.status, bodyText));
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
