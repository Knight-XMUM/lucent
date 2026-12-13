import React, {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type {
  ApiTrafficRecord,
  ConnectionEdge,
  EndpointNode,
  ProcessNode,
  TransportVia,
} from "../types/monitor";
import type { Locale } from "../utils/i18n";
import { ConfirmActionDialog } from "./ConfirmActionDialog";

export type FlowFilter =
  | { kind: "process"; pid: number; label: string }
  | { kind: "via"; via: TransportVia; label: string }
  | {
      kind: "endpoint";
      targetId: string;
      providerSlug: string | null;
      label: string;
    };

interface DataFlowGraphProps {
  listenAddr: string;
  processes: ProcessNode[];
  endpoints: EndpointNode[];
  connections: ConnectionEdge[];
  recentTraffic: ApiTrafficRecord[];
  inFlightCount: number;
  filter: FlowFilter | null;
  busyPid: number | null;
  processFreezeSupported?: boolean;
  locale?: Locale;
  onSelectFilter: (next: FlowFilter | null) => void;
  onToggleProcessStop: (pid: number, stopped: boolean) => void;
}

interface CurveSpec {
  id: string;
  d: string;
  via: TransportVia;
  active: boolean;
  highlighted: boolean;
  dimmed: boolean;
}

function sameCurves(a: CurveSpec[], b: CurveSpec[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    const y = b[i];
    if (
      x.id !== y.id ||
      x.d !== y.d ||
      x.via !== y.via ||
      x.active !== y.active ||
      x.highlighted !== y.highlighted ||
      x.dimmed !== y.dimmed
    ) {
      return false;
    }
  }
  return true;
}

function formatBytes(bytes: number): string {
  if (bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatRate(bps: number): string {
  if (bps <= 0) return "0 B/s";
  if (bps < 1024) return `${Math.round(bps)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
}

function formatMem(mb: number): string {
  if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GB`;
  return `${Math.round(mb)} MB`;
}

export const DataFlowGraph: React.FC<DataFlowGraphProps> = ({
  listenAddr,
  processes,
  endpoints,
  connections,
  recentTraffic,
  inFlightCount,
  filter,
  busyPid,
  processFreezeSupported = true,
  locale = "zh",
  onSelectFilter,
  onToggleProcessStop,
}) => {
  const isEn = locale === "en";
  const containerRef = useRef<HTMLDivElement | null>(null);
  const procListRef = useRef<HTMLDivElement | null>(null);
  const endpointListRef = useRef<HTMLDivElement | null>(null);
  const procRefs = useRef<Map<number, HTMLDivElement>>(new Map());
  const endpointRefs = useRef<Map<string, HTMLDivElement>>(new Map());
  const routerRef = useRef<HTMLDivElement | null>(null);
  const directRef = useRef<HTMLDivElement | null>(null);

  const [curves, setCurves] = useState<CurveSpec[]>([]);
  const [svgSize, setSvgSize] = useState({ width: 0, height: 0 });
  const [expanded, setExpanded] = useState(false);
  const [pendingStopProc, setPendingStopProc] = useState<ProcessNode | null>(
    null
  );

  const routerConnCount = useMemo(
    () => connections.filter((c) => c.via === "router").length,
    [connections]
  );
  const directConnCount = useMemo(
    () => connections.filter((c) => c.via === "direct").length,
    [connections]
  );

  const inFlightProviderSlugs = useMemo(() => {
    const slugs = new Set<string>();
    for (const r of recentTraffic) {
      if (r.inFlight) slugs.add(r.providerSlug);
    }
    return slugs;
  }, [recentTraffic]);

  const activeTargetIdsFromProcesses = useMemo(() => {
    const activePids = new Set<number>();
    for (const p of processes) {
      if (p.txBytesPerSec > 0 || p.rxBytesPerSec > 0) {
        activePids.add(p.pid);
      }
    }
    const targetIds = new Set<string>();
    for (const c of connections) {
      if (activePids.has(c.pid)) {
        targetIds.add(c.targetId);
      }
    }
    return targetIds;
  }, [processes, connections]);

  const matchedSets = useMemo(() => {
    const pids = new Set<number>();
    const vias = new Set<TransportVia>();
    const targetIds = new Set<string>();

    if (!filter) return { pids, vias, targetIds };

    if (filter.kind === "process") {
      pids.add(filter.pid);
      for (const c of connections) {
        if (c.pid === filter.pid) {
          vias.add(c.via);
          targetIds.add(c.targetId);
        }
      }
      const proc = processes.find((p) => p.pid === filter.pid);
      if (proc?.routedConnCount) vias.add("router");
      if (proc?.directConnCount) vias.add("direct");
    } else if (filter.kind === "via") {
      vias.add(filter.via);
      for (const c of connections) {
        if (c.via === filter.via) {
          pids.add(c.pid);
          targetIds.add(c.targetId);
        }
      }
      for (const ep of endpoints) {
        if (ep.via === filter.via) targetIds.add(ep.id);
      }
    } else if (filter.kind === "endpoint") {
      targetIds.add(filter.targetId);
      const ep = endpoints.find((e) => e.id === filter.targetId);
      if (ep) vias.add(ep.via);
      for (const c of connections) {
        if (c.targetId === filter.targetId) {
          pids.add(c.pid);
          vias.add(c.via);
        }
      }
    }

    return { pids, vias, targetIds };
  }, [filter, connections, processes, endpoints]);

  const recomputeCurves = useCallback(() => {
    const container = containerRef.current;
    if (!container) return;

    const cRect = container.getBoundingClientRect();
    const procListRect = procListRef.current?.getBoundingClientRect() ?? null;
    const epListRect = endpointListRef.current?.getBoundingClientRect() ?? null;
    // Functional no-op updates: unchanged geometry must not trigger another render pass.
    setSvgSize((prev) =>
      prev.width === cRect.width && prev.height === cRect.height
        ? prev
        : { width: cRect.width, height: cRect.height }
    );

    const nextCurves: CurveSpec[] = [];

    const isMidpointVisible = (
      elRect: DOMRect,
      clipRect: DOMRect | null
    ): boolean => {
      if (!clipRect || expanded) return true;
      const midY = elRect.top + elRect.height / 2;
      return midY >= clipRect.top - 4 && midY <= clipRect.bottom + 4;
    };

    const makeCurve = (
      fromEl: HTMLElement | null | undefined,
      toEl: HTMLElement | null | undefined,
      id: string,
      via: TransportVia,
      active: boolean,
      highlighted: boolean,
      fromClip: DOMRect | null = null,
      toClip: DOMRect | null = null
    ) => {
      if (!fromEl || !toEl) return;
      const a = fromEl.getBoundingClientRect();
      const b = toEl.getBoundingClientRect();
      if (b.left <= a.right - 8) return;
      if (!isMidpointVisible(a, fromClip) || !isMidpointVisible(b, toClip)) {
        return;
      }

      const x1 = a.right - cRect.left;
      const y1 = a.top + a.height / 2 - cRect.top;
      const x2 = b.left - cRect.left;
      const y2 = b.top + b.height / 2 - cRect.top;
      const dx = Math.max(28, (x2 - x1) * 0.5);

      nextCurves.push({
        id,
        d: `M ${x1.toFixed(1)} ${y1.toFixed(1)} C ${(x1 + dx).toFixed(1)} ${y1.toFixed(1)}, ${(x2 - dx).toFixed(1)} ${y2.toFixed(1)}, ${x2.toFixed(1)} ${y2.toFixed(1)}`,
        via,
        active,
        highlighted,
        dimmed: filter !== null && !highlighted,
      });
    };

    for (const proc of processes) {
      const pEl = procRefs.current.get(proc.pid);
      const procLive = proc.txBytesPerSec > 0 || proc.rxBytesPerSec > 0;
      if (proc.routedConnCount > 0) {
        const hl =
          filter !== null &&
          matchedSets.pids.has(proc.pid) &&
          matchedSets.vias.has("router");
        makeCurve(
          pEl,
          routerRef.current,
          `p-${proc.pid}-router`,
          "router",
          procLive || inFlightCount > 0,
          hl,
          procListRect,
          null
        );
      }
      if (proc.directConnCount > 0) {
        const hl =
          filter !== null &&
          matchedSets.pids.has(proc.pid) &&
          matchedSets.vias.has("direct");
        makeCurve(
          pEl,
          directRef.current,
          `p-${proc.pid}-direct`,
          "direct",
          procLive,
          hl,
          procListRect,
          null
        );
      }
    }

    for (const ep of endpoints) {
      const epEl = endpointRefs.current.get(ep.id);
      const fromEl = ep.via === "router" ? routerRef.current : directRef.current;
      const hl =
        filter !== null &&
        matchedSets.vias.has(ep.via) &&
        matchedSets.targetIds.has(ep.id);
      const epActive =
        (ep.providerSlug !== null &&
          inFlightProviderSlugs.has(ep.providerSlug)) ||
        activeTargetIdsFromProcesses.has(ep.id);
      makeCurve(
        fromEl,
        epEl,
        `${ep.via}-ep-${ep.id}`,
        ep.via,
        epActive,
        hl,
        null,
        epListRect
      );
    }

    setCurves((prev) => (sameCurves(prev, nextCurves) ? prev : nextCurves));
  }, [
    processes,
    endpoints,
    filter,
    matchedSets,
    inFlightCount,
    inFlightProviderSlugs,
    activeTargetIdsFromProcesses,
    expanded,
  ]);

  // Measuring every card forces a synchronous layout, so all triggers (new snapshot data,
  // container resize, list scroll) are coalesced into at most one measurement per frame.
  // The observer is created once and always calls the latest `recomputeCurves` via a ref,
  // instead of being torn down and re-created on every 1 s snapshot.
  const recomputeRef = useRef(recomputeCurves);
  const rafRef = useRef<number | null>(null);

  useLayoutEffect(() => {
    recomputeRef.current = recomputeCurves;
  });

  const scheduleRecompute = useCallback(() => {
    if (rafRef.current !== null) return;
    rafRef.current = window.requestAnimationFrame(() => {
      rafRef.current = null;
      recomputeRef.current();
    });
  }, []);

  useLayoutEffect(() => {
    scheduleRecompute();
  }, [recomputeCurves, scheduleRecompute]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    const observer = new ResizeObserver(scheduleRecompute);
    observer.observe(container);
    return () => {
      observer.disconnect();
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, [scheduleRecompute]);

  const toggleFilter = (candidate: FlowFilter) => {
    if (
      filter &&
      filter.kind === candidate.kind &&
      ((filter.kind === "process" &&
        candidate.kind === "process" &&
        filter.pid === candidate.pid) ||
        (filter.kind === "via" &&
          candidate.kind === "via" &&
          filter.via === candidate.via) ||
        (filter.kind === "endpoint" &&
          candidate.kind === "endpoint" &&
          filter.targetId === candidate.targetId))
    ) {
      onSelectFilter(null);
      return;
    }
    onSelectFilter(candidate);
  };

  const canExpandCanvas = processes.length > 4 || endpoints.length > 4;

  return (
    <section className="rounded-xl border border-[#E2E8F0] bg-white p-4 shadow-[0_1px_3px_rgba(15,23,42,0.03)]">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-[12px] font-semibold tracking-wide text-[#334155] uppercase">
            Task Data Flow
          </h2>
          <span className="text-[11.5px] text-[#94A3B8]">
            {isEn
              ? "Click any task, path, or remote host to filter details below"
              : "点击任务、通道或远端目标可过滤下方明细"}
          </span>
        </div>
        <div className="flex items-center gap-2">
          {canExpandCanvas && (
            <button
              type="button"
              onClick={() => setExpanded((prev) => !prev)}
              className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2.5 py-0.5 text-[11px] font-medium text-[#334155] hover:border-slate-300 hover:bg-white hover:text-[#0F172A]"
            >
              {expanded
                ? isEn
                  ? "Collapse Canvas"
                  : "收起画布"
                : isEn
                  ? "Expand Full Canvas"
                  : "展开全部画布"}
            </button>
          )}
          {filter && (
            <button
              type="button"
              onClick={() => onSelectFilter(null)}
              className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-2 py-0.5 text-[11px] font-medium text-[#475569] hover:border-slate-300 hover:text-[#0F172A]"
            >
              {isEn ? "Clear filter:" : "清除过滤:"} {filter.label} ×
            </button>
          )}
        </div>
      </div>

      <div
        ref={containerRef}
        className="relative grid grid-cols-1 items-start gap-4 lg:grid-cols-[minmax(260px,1.15fr)_minmax(220px,0.78fr)_minmax(290px,1.28fr)] lg:gap-14 xl:gap-16"
      >
        <svg
          width={svgSize.width}
          height={svgSize.height}
          className="pointer-events-none absolute inset-0 hidden lg:block"
          fill="none"
          aria-hidden="true"
        >
          {curves.map((curve) => {
            const strokeColor = curve.active
              ? curve.via === "router"
                ? "#059669"
                : "#2563EB"
              : curve.via === "router"
                ? curve.highlighted
                  ? "#0F172A"
                  : "#64748B"
                : curve.highlighted
                  ? "#2563EB"
                  : "#CBD5E1";

            return (
              <path
                key={curve.id}
                d={curve.d}
                stroke={strokeColor}
                strokeWidth={curve.active || curve.highlighted ? 2.1 : 1.4}
                strokeDasharray={curve.active ? "5 3" : undefined}
                strokeOpacity={
                  curve.dimmed
                    ? 0.16
                    : curve.active || curve.highlighted
                      ? 1
                      : 0.72
                }
                className={
                  curve.active
                    ? "flow-edge-active transition-colors duration-150"
                    : "transition-all duration-150"
                }
              />
            );
          })}
        </svg>

        {/* Column 1: Sub-Processes / Tasks */}
        <div className="relative z-10 flex flex-col gap-2">
          <div className="flex items-center justify-between px-0.5 text-[11px] font-semibold text-[#64748B]">
            <span>TASKS / SUB-PROCESSES</span>
            <span className="font-mono-tabular">{processes.length}</span>
          </div>

          {processes.length === 0 ? (
            <div className="rounded-lg border border-dashed border-[#E2E8F0] bg-[#F8FAFC] px-3.5 py-6 text-center text-[12px] text-[#64748B]">
              {isEn ? "No active subprocesses" : "当前无活跃子进程"}
            </div>
          ) : (
            <div
              ref={procListRef}
              onScroll={scheduleRecompute}
              className={`flex flex-col gap-2 pr-1 ${
                expanded ? "" : "max-h-[480px] overflow-y-auto"
              }`}
            >
              {processes.map((proc) => {
                const isSelected =
                  filter?.kind === "process" && filter.pid === proc.pid;
                const isDimmed =
                  filter !== null &&
                  !isSelected &&
                  !matchedSets.pids.has(proc.pid);
                const isBusy = busyPid === proc.pid;
                const hasLiveTraffic =
                  proc.txBytesPerSec > 0 || proc.rxBytesPerSec > 0;

                return (
                  <div
                    key={proc.pid}
                    ref={(el) => {
                      if (el) procRefs.current.set(proc.pid, el);
                      else procRefs.current.delete(proc.pid);
                    }}
                    role="button"
                    tabIndex={0}
                    onClick={() =>
                      toggleFilter({
                        kind: "process",
                        pid: proc.pid,
                        label: `${proc.name} (${proc.pid})`,
                      })
                    }
                    onKeyDown={(e) => {
                      // Let Enter/Space on the inner Pause/Resume button press that button.
                      if (e.target !== e.currentTarget) return;
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        toggleFilter({
                          kind: "process",
                          pid: proc.pid,
                          label: `${proc.name} (${proc.pid})`,
                        });
                      }
                    }}
                    className={`cursor-pointer rounded-lg border px-3 py-2.5 text-left transition-all ${
                      isSelected
                        ? "border-[#111827] bg-slate-50 ring-1 ring-[#111827]/15"
                        : proc.stopped
                          ? "border-amber-300 bg-amber-50/40"
                          : hasLiveTraffic
                            ? "border-emerald-200 bg-white hover:border-emerald-300"
                            : "border-[#E2E8F0] bg-white hover:border-slate-300"
                    } ${isDimmed ? "opacity-45" : ""}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <span
                          className={`h-2 w-2 shrink-0 rounded-full ${
                            proc.stopped
                              ? "bg-amber-500"
                              : hasLiveTraffic
                                ? "animate-pulse bg-emerald-600"
                                : proc.routedConnCount > 0
                                  ? "bg-emerald-600"
                                  : "bg-blue-500"
                          }`}
                        />
                        <span
                          title={proc.name}
                          className="truncate text-[13px] font-semibold text-[#0F172A]"
                        >
                          {proc.name}
                        </span>
                      </div>

                      <button
                        type="button"
                        disabled={isBusy || !processFreezeSupported}
                        title={
                          processFreezeSupported
                            ? proc.stopped
                              ? isEn
                                ? "Click to resume this process"
                                : "点击恢复该进程运行"
                              : isEn
                                ? "Click to pause this process and network I/O"
                                : "点击暂停该进程及网络通信"
                            : isEn
                              ? "Local process pause/resume is not supported on this OS"
                              : "当前系统暂不支持暂停或恢复本地进程"
                        }
                        onClick={(e) => {
                          e.stopPropagation();
                          if (!processFreezeSupported) return;
                          if (proc.stopped) {
                            onToggleProcessStop(proc.pid, false);
                          } else {
                            setPendingStopProc(proc);
                          }
                        }}
                        className={`shrink-0 rounded border px-1.5 py-0.5 text-[10.5px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
                          proc.stopped
                            ? "border-emerald-300 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                            : "border-[#E2E8F0] bg-[#F8FAFC] text-[#475569] hover:border-slate-300 hover:text-[#0F172A]"
                        }`}
                      >
                        {isBusy
                          ? "..."
                          : proc.stopped
                            ? isEn
                              ? "Resume"
                              : "恢复"
                            : isEn
                              ? "Pause"
                              : "暂停"}
                      </button>
                    </div>

                    <div className="font-mono-tabular mt-1 flex flex-wrap items-center gap-x-2 text-[10.5px] text-[#64748B]">
                      <span>PID {proc.pid}</span>
                      {proc.ppid > 1 && <span>PPID {proc.ppid}</span>}
                      <span>{proc.cpuUsagePct.toFixed(1)}% CPU</span>
                      <span>{formatMem(proc.memoryMb)}</span>
                    </div>

                    <div className="font-mono-tabular mt-1 flex items-center justify-between text-[10.5px]">
                      <span className="text-[#475569]">
                        {proc.activeConnCount} conn
                      </span>
                      {hasLiveTraffic ? (
                        <span className="flex items-center gap-1.5 font-semibold">
                          <span className="text-emerald-700">
                            ↑{formatRate(proc.txBytesPerSec)}
                          </span>
                          <span className="text-blue-700">
                            ↓{formatRate(proc.rxBytesPerSec)}
                          </span>
                        </span>
                      ) : (
                        <span className="text-[#94A3B8]">idle</span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Column 2: Data Path */}
        <div className="relative z-10 flex flex-col gap-2 lg:self-center">
          <div className="flex items-center justify-between px-0.5 text-[11px] font-semibold text-[#64748B]">
            <span>DATA PATH</span>
            <span className="font-mono-tabular">2</span>
          </div>

          <div className="flex flex-col gap-3">
            <div
              ref={routerRef}
              role="button"
              tabIndex={0}
              onClick={() =>
                toggleFilter({
                  kind: "via",
                  via: "router",
                  label: `Local Router (${listenAddr})`,
                })
              }
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  toggleFilter({
                    kind: "via",
                    via: "router",
                    label: `Local Router (${listenAddr})`,
                  });
                }
              }}
              className={`cursor-pointer rounded-xl border-[1.8px] border-[#111827] bg-white px-4 py-3.5 text-left transition-all ${
                filter?.kind === "via" && filter.via === "router"
                  ? "ring-2 ring-[#111827]/20"
                  : "hover:shadow-xs"
              } ${
                filter !== null && !matchedSets.vias.has("router")
                  ? "opacity-45"
                  : ""
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[13.5px] font-bold text-[#0F172A]">
                  Local Router
                </span>
                <span className="font-mono-tabular rounded bg-[#F1F5F9] px-2 py-0.5 text-[11px] font-semibold text-[#0F172A]">
                  {listenAddr}
                </span>
              </div>
              <p className="mt-1.5 text-[11.5px] text-[#475569]">
                {isEn
                  ? "Protocol-aware · Tracks model, bytes & payload tags"
                  : "协议感知 · 记录 Model / 字节 / 载荷标记"}
              </p>
              <div className="font-mono-tabular mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-[#F1F5F9] pt-2 text-[11px] text-[#334155]">
                <span>{routerConnCount} active conn</span>
                {inFlightCount > 0 && (
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2 py-0.5 text-[10.5px] font-semibold text-emerald-700">
                    <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-600" />
                    {inFlightCount} streaming
                  </span>
                )}
              </div>
            </div>

            <div
              ref={directRef}
              role="button"
              tabIndex={0}
              onClick={() =>
                toggleFilter({
                  kind: "via",
                  via: "direct",
                  label: "Direct TCP Socket",
                })
              }
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  toggleFilter({
                    kind: "via",
                    via: "direct",
                    label: "Direct TCP Socket",
                  });
                }
              }}
              className={`cursor-pointer rounded-xl border bg-[#F8FAFC]/70 px-4 py-3.5 text-left transition-all ${
                filter?.kind === "via" && filter.via === "direct"
                  ? "border-[#2563EB] bg-blue-50/30 ring-1 ring-[#2563EB]/20"
                  : "border-[#CBD5E1] hover:border-slate-400"
              } ${
                filter !== null && !matchedSets.vias.has("direct")
                  ? "opacity-45"
                  : ""
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[13.5px] font-semibold text-[#0F172A]">
                  Direct TCP Socket
                </span>
                <span className="rounded bg-white px-2 py-0.5 text-[10.5px] font-medium text-[#475569] ring-1 ring-[#E2E8F0]">
                  {isEn ? "OS Direct" : "OS 直连"}
                </span>
              </div>
              <p className="mt-1.5 text-[11.5px] text-[#64748B]">
                {isEn
                  ? "Outbound sockets bypassing local router"
                  : "未经过本地路由的外部连接"}
              </p>
              <div className="font-mono-tabular mt-2 border-t border-[#E2E8F0]/70 pt-2 text-[11px] text-[#475569]">
                {directConnCount} active conn
              </div>
            </div>
          </div>
        </div>

        {/* Column 3: Providers & Remote Hosts */}
        <div className="relative z-10 flex flex-col gap-2">
          <div className="flex items-center justify-between px-0.5 text-[11px] font-semibold text-[#64748B]">
            <span>ROUTES &amp; REMOTE HOSTS</span>
            <span className="font-mono-tabular">{endpoints.length}</span>
          </div>

          {endpoints.length === 0 ? (
            <div className="rounded-lg border border-dashed border-[#E2E8F0] bg-[#F8FAFC] px-3.5 py-6 text-center text-[12px] text-[#64748B]">
              {isEn ? "No active remote connections" : "当前无活跃远端连接"}
            </div>
          ) : (
            <div
              ref={endpointListRef}
              onScroll={scheduleRecompute}
              className={`flex flex-col gap-2 pr-1 ${
                expanded ? "" : "max-h-[480px] overflow-y-auto"
              }`}
            >
              {endpoints.map((ep) => {
                const isSelected =
                  filter?.kind === "endpoint" && filter.targetId === ep.id;
                const isDimmed =
                  filter !== null &&
                  !isSelected &&
                  !matchedSets.targetIds.has(ep.id);
                const isStreaming =
                  ep.providerSlug !== null &&
                  inFlightProviderSlugs.has(ep.providerSlug);

                return (
                  <div
                    key={ep.id}
                    ref={(el) => {
                      if (el) endpointRefs.current.set(ep.id, el);
                      else endpointRefs.current.delete(ep.id);
                    }}
                    role="button"
                    tabIndex={0}
                    onClick={() =>
                      toggleFilter({
                        kind: "endpoint",
                        targetId: ep.id,
                        providerSlug: ep.providerSlug,
                        label: ep.resolvedHost ?? ep.label,
                      })
                    }
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        toggleFilter({
                          kind: "endpoint",
                          targetId: ep.id,
                          providerSlug: ep.providerSlug,
                          label: ep.resolvedHost ?? ep.label,
                        });
                      }
                    }}
                    className={`cursor-pointer rounded-lg border px-3 py-2.5 text-left transition-all ${
                      isSelected
                        ? "border-[#111827] bg-slate-50 ring-1 ring-[#111827]/15"
                        : isStreaming
                          ? "border-emerald-300 bg-emerald-50/20"
                          : "border-[#E2E8F0] bg-white hover:border-slate-300"
                    } ${isDimmed ? "opacity-45" : ""}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span
                        title={ep.resolvedHost ?? ep.label}
                        className="truncate text-[13px] font-semibold text-[#0F172A]"
                      >
                        {ep.resolvedHost ?? ep.label}
                      </span>
                      <div className="flex shrink-0 items-center gap-1">
                        {isStreaming && (
                          <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-600" />
                        )}
                        {ep.isTunFakeIp ? (
                          <span className="rounded bg-violet-50 px-1.5 py-0.5 text-[10px] font-semibold text-violet-700">
                            TUN Fake-IP
                          </span>
                        ) : (
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                              ep.isConfiguredProvider
                                ? "bg-emerald-50 text-emerald-700"
                                : "bg-slate-100 text-slate-600"
                            }`}
                          >
                            {ep.isConfiguredProvider
                              ? "Provider"
                              : "Direct Host"}
                          </span>
                        )}
                      </div>
                    </div>

                    <div
                      title={
                        ep.resolvedHost
                          ? `${ep.label} · ${ep.subtitle}`
                          : ep.subtitle
                      }
                      className="font-mono-tabular mt-0.5 truncate text-[11px] text-[#64748B]"
                    >
                      {ep.resolvedHost ? `${ep.label} · ${ep.subtitle}` : ep.subtitle}
                    </div>

                    <div className="font-mono-tabular mt-1.5 flex flex-wrap items-center gap-x-2.5 text-[10.5px] text-[#475569]">
                      <span>{ep.activeConnCount} conn</span>
                      {ep.routedReqCount > 0 && (
                        <span>{ep.routedReqCount} req</span>
                      )}
                      {(ep.totalTxBytes > 0 || ep.totalRxBytes > 0) && (
                        <span>
                          ↑{formatBytes(ep.totalTxBytes)} ↓
                          {formatBytes(ep.totalRxBytes)}
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      <ConfirmActionDialog
        open={pendingStopProc !== null}
        title={isEn ? "Pause this process?" : "确认暂停进程？"}
        description={
          isEn
            ? "Execution and network traffic will pause immediately until you click Resume."
            : "暂停后该进程将停止执行与网络通信，直到您点击「恢复」。"
        }
        details={
          pendingStopProc
            ? [
                {
                  label: isEn ? "Process" : "进程名称",
                  value: pendingStopProc.name,
                },
                {
                  label: "PID",
                  value: String(pendingStopProc.pid),
                  mono: true,
                },
              ]
            : undefined
        }
        note={
          isEn
            ? "Reversible in 1 click; also auto-resumed whenever Lucent exits."
            : "该操作可随时一键恢复；退出 Lucent 时也会自动恢复进程运行。"
        }
        confirmLabel={isEn ? "Confirm Pause" : "确认暂停"}
        locale={locale}
        tone="danger"
        busy={pendingStopProc !== null && busyPid === pendingStopProc.pid}
        onConfirm={() => {
          if (!pendingStopProc) return;
          const pid = pendingStopProc.pid;
          setPendingStopProc(null);
          onToggleProcessStop(pid, true);
        }}
        onCancel={() => setPendingStopProc(null)}
      />
    </section>
  );
};
