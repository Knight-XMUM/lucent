import React, { useMemo, useState } from "react";
import type {
  ApiTrafficRecord,
  AppGroupNode,
  ChainHopAction,
  ConnectionEdge,
  EndpointNode,
  ProcessNode,
  RoutingProvider,
} from "../types/monitor";
import type { Locale } from "../utils/i18n";
import { DataFlowGraph, type FlowFilter } from "./DataFlowGraph";
import { PipelineBlockStrip } from "./PipelineBlockStrip";

interface AppDetailViewProps {
  listenAddr: string;
  app: AppGroupNode;
  processes: ProcessNode[];
  connections: ConnectionEdge[];
  endpoints: EndpointNode[];
  recentTraffic: ApiTrafficRecord[];
  providers: RoutingProvider[];
  inFlightCount: number;
  busyPid: number | null;
  busyActionKey: string | null;
  probingDocker: boolean;
  processFreezeSupported?: boolean;
  locale?: Locale;
  onBack: () => void;
  onToggleProcessStop: (pid: number, stopped: boolean) => void;
  onControlHop: (action: ChainHopAction) => Promise<void>;
  onProbeDocker: (containerIds?: string[]) => Promise<void>;
  onClearTraffic: () => Promise<void>;
}

type DetailTab = "sockets" | "routes";

function formatRate(bps: number): string {
  if (bps <= 0) return "0 B/s";
  if (bps < 1024) return `${Math.round(bps)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
}

function formatBytes(bytes: number): string {
  if (bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatMem(mb: number): string {
  if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GB`;
  return `${Math.round(mb)} MB`;
}

function formatTime(ms: number): string {
  try {
    return new Date(ms).toLocaleTimeString("zh-CN", {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return "--:--:--";
  }
}

export const AppDetailView: React.FC<AppDetailViewProps> = ({
  listenAddr,
  app,
  processes,
  connections,
  endpoints,
  recentTraffic,
  providers,
  inFlightCount,
  busyPid,
  busyActionKey,
  probingDocker,
  processFreezeSupported = true,
  locale = "zh",
  onBack,
  onToggleProcessStop,
  onControlHop,
  onProbeDocker,
  onClearTraffic,
}) => {
  const isEn = locale === "en";
  const [filter, setFilter] = useState<FlowFilter | null>(null);
  const [activeTab, setActiveTab] = useState<DetailTab>("sockets");
  const [copiedSlug, setCopiedSlug] = useState<string | null>(null);

  const appProcesses = useMemo(
    () => processes.filter((p) => p.appGroupId === app.id),
    [processes, app.id]
  );

  const appConnections = useMemo(
    () => connections.filter((c) => c.appGroupId === app.id),
    [connections, app.id]
  );

  const appEndpoints = useMemo(() => {
    const targetIds = new Set(appConnections.map((c) => c.targetId));
    const hasRouterConn = appConnections.some((c) => c.via === "router");
    return endpoints.filter(
      (ep) =>
        targetIds.has(ep.id) ||
        (hasRouterConn && ep.via === "router" && ep.routedReqCount > 0)
    );
  }, [endpoints, appConnections]);

  const procByPid = useMemo(() => {
    const map = new Map<number, ProcessNode>();
    for (const p of appProcesses) map.set(p.pid, p);
    return map;
  }, [appProcesses]);

  const filteredConnections = useMemo(() => {
    if (!filter) return appConnections;
    if (filter.kind === "process") {
      return appConnections.filter((c) => c.pid === filter.pid);
    }
    if (filter.kind === "via") {
      return appConnections.filter((c) => c.via === filter.via);
    }
    return appConnections.filter((c) => c.targetId === filter.targetId);
  }, [appConnections, filter]);

  const filteredTraffic = useMemo(() => {
    if (!filter) return recentTraffic;
    if (filter.kind === "via") {
      return filter.via === "router" ? recentTraffic : [];
    }
    if (filter.kind === "endpoint") {
      if (!filter.providerSlug) return [];
      return recentTraffic.filter(
        (t) => t.providerSlug === filter.providerSlug
      );
    }
    return recentTraffic;
  }, [recentTraffic, filter]);

  const handleCopy = async (url: string, slug: string) => {
    try {
      await navigator.clipboard.writeText(url);
      setCopiedSlug(slug);
      window.setTimeout(() => setCopiedSlug(null), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  const defaultProvider =
    providers.find((p) => p.isDefault) ?? providers[0] ?? null;

  const hasDockerContext =
    app.isDockerStack || app.pipelineBlocks.some((b) => b.hasDockerHop);

  const dockerContainerIds = useMemo(() => {
    const ids = new Set<string>();
    for (const block of app.pipelineBlocks) {
      for (const hop of block.hops) {
        if (hop.containerId) {
          ids.add(hop.containerId);
        }
      }
    }
    return Array.from(ids);
  }, [app.pipelineBlocks]);

  const hasAutoResumeCountdown =
    app.autoResumeRemainingSecs != null && app.autoResumeRemainingSecs > 0;
  const primaryBlock = app.pipelineBlocks[0] ?? null;
  const restoreActionKey = primaryBlock
    ? `blockWholePipeline:${primaryBlock.id}`
    : app.pids[0] !== undefined
      ? `processStop:${app.pids[0]}`
      : "";
  const isRestoreBusy =
    restoreActionKey !== "" && busyActionKey === restoreActionKey;

  const handleImmediateRestore = () => {
    if (primaryBlock?.blocked) {
      void onControlHop({
        kind: "blockWholePipeline",
        targetId: primaryBlock.id,
        appGroupId: app.id,
        enable: false,
      });
      return;
    }
    const pausedDockerHop = app.pipelineBlocks
      .flatMap((b) => b.hops)
      .find(
        (h) =>
          h.kind === "dockerContainer" && h.blockedOrPaused && h.containerId
      );
    if (pausedDockerHop?.containerId) {
      void onControlHop({
        kind: "dockerPause",
        targetId: pausedDockerHop.containerId,
        appGroupId: app.id,
        enable: false,
      });
      return;
    }
    const stoppedPid =
      appProcesses.find((p) => p.stopped)?.pid ??
      app.pipelineBlocks
        .flatMap((b) => b.hops)
        .find((h) => h.blockedOrPaused && h.pid !== null)?.pid ??
      app.pids[0];
    if (stoppedPid !== undefined && stoppedPid !== null) {
      void onControlHop({
        kind: "processStop",
        targetId: String(stoppedPid),
        appGroupId: app.id,
        enable: false,
      });
    } else if (primaryBlock) {
      void onControlHop({
        kind: "blockWholePipeline",
        targetId: primaryBlock.id,
        appGroupId: app.id,
        enable: false,
      });
    }
  };

  return (
    <div className="flex flex-col gap-3">
      {/* Level-2 Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#E2E8F0] bg-white px-4 py-3 shadow-[0_1px_3px_rgba(15,23,42,0.03)]">
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={onBack}
            className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-1 text-[12px] font-semibold text-[#334155] hover:border-slate-300 hover:bg-white hover:text-[#0F172A]"
          >
            {isEn ? "← Overview" : "← 返回总览"}
          </button>

          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-[16px] font-bold tracking-tight text-[#0F172A]">
              {app.name}
            </h1>
            <span className="font-mono-tabular rounded bg-[#F1F5F9] px-2 py-0.5 text-[11px] font-semibold text-[#475569]">
              {app.pids.length} {app.pids.length === 1 ? "task" : "tasks"}
            </span>

            {hasAutoResumeCountdown && (
              <div className="inline-flex items-center gap-1.5 rounded-full bg-amber-100 py-0.5 pr-1 pl-2.5 text-[11px] font-bold text-amber-800 ring-1 ring-amber-200">
                <span className="font-mono-tabular">
                  {isEn
                    ? `Auto-Frozen · resumes in ${app.autoResumeRemainingSecs}s`
                    : `自动冻结 · ${app.autoResumeRemainingSecs}s 后恢复`}
                </span>
                <button
                  type="button"
                  disabled={isRestoreBusy}
                  onClick={handleImmediateRestore}
                  className="rounded-full border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-[10.5px] font-semibold text-emerald-700 transition-colors hover:bg-emerald-100 disabled:opacity-50"
                >
                  {isRestoreBusy ? "..." : isEn ? "Resume Now" : "立即恢复"}
                </button>
              </div>
            )}

            {hasDockerContext && (
              <button
                type="button"
                disabled={probingDocker}
                onClick={() =>
                  void onProbeDocker(
                    dockerContainerIds.length > 0
                      ? dockerContainerIds
                      : undefined
                  )
                }
                title={
                  isEn
                    ? "Run on-demand /proc/net/tcp probe inside containers (never polled automatically in background)"
                    : "按需执行一次容器 /proc/net/tcp 连接探测（平时不在后台轮询 docker exec）"
                }
                className="rounded-md border border-sky-200 bg-sky-50 px-2.5 py-1 text-[11.5px] font-semibold text-sky-700 transition-colors hover:border-sky-300 hover:bg-sky-100 disabled:opacity-50"
              >
                {probingDocker
                  ? isEn
                    ? "Probing..."
                    : "探测中..."
                  : isEn
                    ? "Probe Containers"
                    : "探测容器连接"}
              </button>
            )}
          </div>
        </div>

        <div className="font-mono-tabular flex flex-wrap items-center gap-3 text-[11.5px] text-[#475569]">
          <span>
            CPU <strong className="text-[#0F172A]">{app.cpuUsagePct.toFixed(1)}%</strong>
          </span>
          <span className="text-[#CBD5E1]">·</span>
          <span>
            RAM <strong className="text-[#0F172A]">{formatMem(app.memoryMb)}</strong>
          </span>
          <span className="text-[#CBD5E1]">·</span>
          <span
            className={
              app.txBytesPerSec > 0
                ? "font-semibold text-emerald-700"
                : "text-[#64748B]"
            }
          >
            ↑{formatRate(app.txBytesPerSec)}
          </span>
          <span
            className={
              app.rxBytesPerSec > 0
                ? "font-semibold text-blue-700"
                : "text-[#64748B]"
            }
          >
            ↓{formatRate(app.rxBytesPerSec)}
          </span>
          {(app.totalTxBytes > 0 || app.totalRxBytes > 0) && (
            <>
              <span className="text-[#CBD5E1]">·</span>
              <span className="text-[#64748B]">
                Total ↑{formatBytes(app.totalTxBytes)} ↓
                {formatBytes(app.totalRxBytes)}
              </span>
            </>
          )}
        </div>
      </div>

      {/* Hop-by-Hop Pipeline Blocks */}
      {app.pipelineBlocks.length > 0 && (
        <PipelineBlockStrip
          blocks={app.pipelineBlocks}
          busyActionKey={busyActionKey}
          processFreezeSupported={processFreezeSupported}
          locale={locale}
          onControlHop={onControlHop}
        />
      )}

      {/* Focused Single-App DataFlowGraph */}
      <DataFlowGraph
        listenAddr={listenAddr}
        processes={appProcesses}
        endpoints={appEndpoints}
        connections={appConnections}
        recentTraffic={recentTraffic}
        inFlightCount={inFlightCount}
        filter={filter}
        busyPid={busyPid}
        processFreezeSupported={processFreezeSupported}
        locale={locale}
        onSelectFilter={setFilter}
        onToggleProcessStop={onToggleProcessStop}
      />

      {/* Focused 2-Tab Detail Panel */}
      <section className="flex flex-1 flex-col rounded-xl border border-[#E2E8F0] bg-white shadow-[0_1px_3px_rgba(15,23,42,0.03)]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] px-4 py-2">
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setActiveTab("sockets")}
              className={`rounded-md px-3 py-1.5 text-[12.5px] font-semibold transition-colors ${
                activeTab === "sockets"
                  ? "bg-[#0F172A] text-white"
                  : "text-[#475569] hover:bg-slate-100 hover:text-[#0F172A]"
              }`}
            >
              Tasks &amp; Sockets{" "}
              <span className="font-mono-tabular opacity-80">
                ({filteredConnections.length})
              </span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab("routes")}
              className={`rounded-md px-3 py-1.5 text-[12.5px] font-semibold transition-colors ${
                activeTab === "routes"
                  ? "bg-[#0F172A] text-white"
                  : "text-[#475569] hover:bg-slate-100 hover:text-[#0F172A]"
              }`}
            >
              API &amp; Routes{" "}
              <span className="font-mono-tabular opacity-80">
                ({filteredTraffic.length})
              </span>
            </button>
          </div>

          <div className="flex items-center gap-2">
            {filter && (
              <button
                type="button"
                onClick={() => setFilter(null)}
                className="rounded-md bg-slate-100 px-2 py-1 text-[11px] font-medium text-[#334155] hover:bg-slate-200"
              >
                {isEn ? "Filtered:" : "已过滤:"} {filter.label} ×
              </button>
            )}
            {activeTab === "routes" && recentTraffic.length > 0 && (
              <button
                type="button"
                onClick={() => void onClearTraffic()}
                className="rounded-md border border-[#E2E8F0] px-2.5 py-1 text-[11.5px] font-medium text-[#475569] hover:bg-slate-50 hover:text-[#0F172A]"
              >
                {isEn ? "Clear" : "清空记录"}
              </button>
            )}
          </div>
        </div>

        {/* Tab 1: Tasks & Sockets */}
        {activeTab === "sockets" && (
          <div className="overflow-x-auto">
            {filteredConnections.length === 0 ? (
              <div className="px-4 py-10 text-center text-[12.5px] text-[#64748B]">
                {isEn
                  ? "No active TCP connections matching this filter."
                  : "该软件当前无匹配的活跃 TCP 连接。"}
              </div>
            ) : (
              <table className="w-full border-collapse text-left text-[12px]">
                <thead>
                  <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[11px] font-semibold text-[#64748B]">
                    <th className="px-4 py-2">Task / PID</th>
                    <th className="px-4 py-2">CPU · RAM</th>
                    <th className="px-4 py-2">Path</th>
                    <th className="px-4 py-2">Local -&gt; Remote</th>
                    <th className="px-4 py-2">Host / Target</th>
                    <th className="px-4 py-2">TX / RX Rate</th>
                    <th className="px-4 py-2 text-right">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F1F5F9]">
                  {filteredConnections.map((conn) => {
                    const proc = procByPid.get(conn.pid);
                    const tx = proc?.txBytesPerSec ?? 0;
                    const rx = proc?.rxBytesPerSec ?? 0;
                    const hasRate = tx > 0 || rx > 0;

                    return (
                      <tr key={conn.id} className="hover:bg-[#F8FAFC]/80">
                        <td className="px-4 py-2.5">
                          <span className="font-semibold text-[#0F172A]">
                            {conn.processName}
                          </span>{" "}
                          <span className="font-mono-tabular text-[#64748B]">
                            ({conn.pid})
                          </span>
                        </td>
                        <td className="font-mono-tabular px-4 py-2.5 text-[11.5px] text-[#475569]">
                          {proc
                            ? `${proc.cpuUsagePct.toFixed(1)}% · ${formatMem(proc.memoryMb)}`
                            : "-"}
                        </td>
                        <td className="px-4 py-2.5">
                          <span
                            className={`inline-block rounded px-2 py-0.5 text-[11px] font-semibold ${
                              conn.via === "router"
                                ? "bg-[#0F172A] text-white"
                                : "bg-slate-100 text-[#475569]"
                            }`}
                          >
                            {conn.via === "router"
                              ? "Local Router"
                              : "Direct TCP"}
                          </span>
                        </td>
                        <td className="font-mono-tabular px-4 py-2.5 text-[#334155]">
                          {conn.localAddr} -&gt; {conn.remoteAddr}
                        </td>
                        <td className="px-4 py-2.5">
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono-tabular font-medium text-[#0F172A]">
                              {conn.resolvedHost ?? conn.targetLabel}
                            </span>
                            {conn.isTunFakeIp && (
                              <span className="rounded bg-violet-50 px-1.5 py-0.5 text-[10px] font-semibold text-violet-700">
                                TUN Fake-IP
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="font-mono-tabular px-4 py-2.5 text-[11.5px]">
                          {hasRate ? (
                            <span className="inline-flex items-center gap-2 font-semibold">
                              <span className="text-emerald-700">
                                ↑{formatRate(tx)}
                              </span>
                              <span className="text-blue-700">
                                ↓{formatRate(rx)}
                              </span>
                            </span>
                          ) : (
                            <span className="text-[#94A3B8]">idle</span>
                          )}
                        </td>
                        <td className="font-mono-tabular px-4 py-2.5 text-right text-[11px] text-[#475569]">
                          {conn.state}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        )}

        {/* Tab 2: API & Routes */}
        {activeTab === "routes" && (
          <div className="flex flex-col">
            {/* Quick Route Copy Strip */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#F1F5F9] bg-[#F8FAFC]/80 px-4 py-2.5 text-[11.5px]">
              <span className="text-[#475569]">
                {isEn ? (
                  <>
                    Point <strong className="text-[#0F172A]">{app.name}</strong>
                    &apos;s API Base URL to the local router to observe model,
                    bytes &amp; streaming status live:
                  </>
                ) : (
                  <>
                    将 <strong className="text-[#0F172A]">{app.name}</strong> 的
                    API Base URL 指向本地路由，即可实时观测 Model、字节数与流式状态：
                  </>
                )}
              </span>
              <div className="flex flex-wrap items-center gap-1.5">
                {providers.slice(0, 4).map((p) => (
                  <button
                    key={p.slug}
                    type="button"
                    onClick={() => void handleCopy(p.localBaseUrl, p.slug)}
                    className="font-mono-tabular rounded border border-[#E2E8F0] bg-white px-2 py-0.5 text-[11px] text-[#0F172A] hover:border-[#111827]"
                  >
                    /p/{p.slug}{" "}
                    <span className="text-[10px] font-semibold text-[#64748B]">
                      {copiedSlug === p.slug ? "Copied" : "Copy"}
                    </span>
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              {filteredTraffic.length === 0 ? (
                <div className="px-4 py-10 text-center text-[12.5px] text-[#64748B]">
                  {isEn ? (
                    <>
                      No API traffic recorded through Local Router yet. Copy{" "}
                      <code className="font-mono-tabular rounded bg-[#F1F5F9] px-1.5 py-0.5 font-semibold text-[#0F172A]">
                        {defaultProvider?.localBaseUrl ??
                          `http://${listenAddr}/p/openrouter`}
                      </code>{" "}
                      into your client settings.
                    </>
                  ) : (
                    <>
                      暂无经过 Local Router 的 API 请求记录。可复制{" "}
                      <code className="font-mono-tabular rounded bg-[#F1F5F9] px-1.5 py-0.5 font-semibold text-[#0F172A]">
                        {defaultProvider?.localBaseUrl ??
                          `http://${listenAddr}/p/openrouter`}
                      </code>{" "}
                      配置到客户端。
                    </>
                  )}
                </div>
              ) : (
                <table className="w-full border-collapse text-left text-[12px]">
                  <thead>
                    <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[11px] font-semibold text-[#64748B]">
                      <th className="px-4 py-2">Time</th>
                      <th className="px-4 py-2">Provider</th>
                      <th className="px-4 py-2">Method &amp; Path</th>
                      <th className="px-4 py-2">Model</th>
                      <th className="px-4 py-2">Req / Resp Bytes</th>
                      <th className="px-4 py-2">Status · Latency</th>
                      <th className="px-4 py-2 text-right">Flags</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F1F5F9]">
                    {filteredTraffic.map((rec) => (
                      <tr
                        key={rec.id}
                        className={
                          rec.inFlight
                            ? "bg-emerald-50/35 hover:bg-emerald-50/55"
                            : "hover:bg-[#F8FAFC]/80"
                        }
                      >
                        <td className="font-mono-tabular px-4 py-2.5 text-[#64748B]">
                          {formatTime(rec.timestampMs)}
                        </td>
                        <td className="px-4 py-2.5 font-semibold text-[#0F172A]">
                          {rec.providerName}
                        </td>
                        <td className="font-mono-tabular max-w-[240px] truncate px-4 py-2.5 text-[#334155]">
                          <span className="font-semibold text-[#0F172A]">
                            {rec.method}
                          </span>{" "}
                          {rec.path}
                        </td>
                        <td className="font-mono-tabular px-4 py-2.5 text-[#334155]">
                          {rec.model ?? "-"}
                        </td>
                        <td className="font-mono-tabular px-4 py-2.5 text-[#475569]">
                          <span>{formatBytes(rec.reqBytes)}</span>
                          <span className="mx-1 text-[#94A3B8]">/</span>
                          <span
                            className={
                              rec.inFlight
                                ? "font-semibold text-emerald-700"
                                : undefined
                            }
                          >
                            {formatBytes(rec.respBytes)}
                          </span>
                        </td>
                        <td className="font-mono-tabular px-4 py-2.5">
                          {rec.inFlight ? (
                            <span className="inline-flex items-center gap-1.5 rounded bg-emerald-100 px-2 py-0.5 text-[10.5px] font-bold text-emerald-800">
                              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-600" />
                              STREAMING
                            </span>
                          ) : (
                            <>
                              <span
                                className={`rounded px-1.5 py-0.5 text-[11px] font-semibold ${
                                  rec.blocked || rec.status >= 400
                                    ? "bg-red-50 text-red-700"
                                    : "bg-emerald-50 text-emerald-700"
                                }`}
                              >
                                {rec.status}
                              </span>{" "}
                              <span className="text-[#64748B]">
                                {rec.latencyMs}ms
                              </span>
                            </>
                          )}
                        </td>
                        <td className="px-4 py-2.5 text-right">
                          {rec.flags.length === 0 ? (
                            <span className="text-[#94A3B8]">-</span>
                          ) : (
                            <div className="flex flex-wrap justify-end gap-1">
                              {rec.flags.map((flag) => (
                                <span
                                  key={flag}
                                  className="font-mono-tabular rounded bg-amber-50 px-1.5 py-0.5 text-[10.5px] font-semibold text-amber-800"
                                >
                                  {flag}
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        )}
      </section>
    </div>
  );
};
