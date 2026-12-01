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
let resolvedHttpBase: string | null = null;

function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    ("__TAURI_INTERNALS__" in window || "__TAURI__" in window)
  );
}

async function resolveMonitorHttpBase(): Promise<string> {
  if (resolvedHttpBase) {
    return resolvedHttpBase;
  }

  for (const port of PROBE_PORTS) {
    const candidate = `http://127.0.0.1:${port}`;
    try {
      const res = await fetch(`${candidate}/_monitor/snapshot`, {
        method: "GET",
      });
      if (!res.ok) continue;
      const data = (await res.json()) as Partial<MonitorSnapshot>;
      if (
        typeof data.listenAddr === "string" &&
        Array.isArray(data.providers)
      ) {
        resolvedHttpBase = candidate;
        return candidate;
      }
    } catch {
      // Try next loopback port
    }
  }

  throw new Error(
    "Local Lucent router not reachable on 127.0.0.1:3425..3435"
  );
}

async function fetchJson<T>(path: string, options?: RequestInit): Promise<T> {
  const base = await resolveMonitorHttpBase();
  let response: Response;
  try {
    response = await fetch(`${base}${path}`, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(options?.headers ?? {}),
      },
    });
  } catch (err) {
    resolvedHttpBase = null;
    throw err;
  }

  if (!response.ok) {
    if (response.status === 404) {
      resolvedHttpBase = null;
    }
    const bodyText = await response.text().catch(() => "");
    throw new Error(
      `Monitor API error (${response.status}): ${bodyText || response.statusText}`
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
  onStatus?: (status: StreamStatus) => void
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

  let eventSource: EventSource | null = null;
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
    } catch {
      if (!disposed) {
        onStatus?.("reconnecting");
        scheduleReconnect(1500);
      }
      return;
    }

    if (disposed) return;

    const es = new EventSource(`${base}/_monitor/events`);
    eventSource = es;

    es.onopen = () => {
      if (!disposed) {
        onStatus?.("live");
      }
    };

    es.addEventListener("snapshot", (ev: Event) => {
      if (disposed) return;
      try {
        const msg = ev as MessageEvent<string>;
        const payload = JSON.parse(msg.data) as MonitorSnapshot;
        onStatus?.("live");
        onSnapshot(payload);
      } catch {
        // Ignore malformed frame
      }
    });

    es.onerror = () => {
      if (disposed) return;
      es.close();
      if (eventSource === es) {
        eventSource = null;
      }
      resolvedHttpBase = null;
      onStatus?.("reconnecting");
      scheduleReconnect(1500);
    };
  };

  void connectSse();

  return () => {
    disposed = true;
    if (reconnectTimer !== null) {
      window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (eventSource) {
      eventSource.close();
      eventSource = null;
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
  autoFreeze: boolean
): Promise<MonitorSnapshot> {
  if (isTauriRuntime()) {
    return invoke<MonitorSnapshot>("set_burst_fuse_config", {
      thresholdMb,
      autoFreeze,
    });
  }
  return fetchJson<MonitorSnapshot>("/_monitor/fuse/config", {
    method: "POST",
    body: JSON.stringify({ thresholdMb, autoFreeze }),
  });
}
