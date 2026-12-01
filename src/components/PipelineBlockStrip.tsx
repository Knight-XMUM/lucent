import React, { useState } from "react";
import type {
  ChainHop,
  ChainHopAction,
  HopKind,
  PipelineBlock,
} from "../types/monitor";

interface PipelineBlockStripProps {
  blocks: PipelineBlock[];
  busyActionKey: string | null;
  onControlHop: (action: ChainHopAction) => Promise<void>;
}

const HOP_KIND_META: Record<
  HopKind,
  { badge: string; badgeClass: string; borderClass: string }
> = {
  hostProcess: {
    badge: "Host Process",
    badgeClass: "bg-slate-100 text-slate-700",
    borderClass: "border-[#CBD5E1]",
  },
  localRouter: {
    badge: "Local Router",
    badgeClass: "bg-[#0F172A] text-white",
    borderClass: "border-[#111827] border-[1.6px]",
  },
  localRelay: {
    badge: "Local Relay",
    badgeClass: "bg-amber-50 text-amber-800",
    borderClass: "border-amber-300",
  },
  dockerContainer: {
    badge: "Docker",
    badgeClass: "bg-sky-50 text-sky-700",
    borderClass: "border-sky-300",
  },
  remoteEndpoint: {
    badge: "Remote",
    badgeClass: "bg-emerald-50 text-emerald-700",
    borderClass: "border-[#E2E8F0]",
  },
};

function formatRate(bps: number): string {
  if (bps <= 0) return "0 B/s";
  if (bps < 1024) return `${Math.round(bps)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
}

function deriveRouterTargetId(hop: ChainHop): string {
  if (hop.id.startsWith("prov:")) {
    return hop.id.slice("prov:".length);
  }
  if (hop.id.startsWith("ep:")) {
    return hop.id.slice("ep:".length);
  }
  return hop.label;
}

export const PipelineBlockStrip: React.FC<PipelineBlockStripProps> = ({
  blocks,
  busyActionKey,
  onControlHop,
}) => {
  const [copiedHopId, setCopiedHopId] = useState<string | null>(null);

  if (blocks.length === 0) return null;

  const handleCopyProbe = async (hop: ChainHop) => {
    if (!hop.probeEnvHint) return;
    try {
      await navigator.clipboard.writeText(hop.probeEnvHint);
      setCopiedHopId(hop.id);
      window.setTimeout(() => setCopiedHopId(null), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <section className="flex flex-col gap-3 rounded-xl border border-[#E2E8F0] bg-white p-4 shadow-[0_1px_3px_rgba(15,23,42,0.03)]">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <h2 className="text-[12px] font-semibold tracking-wide text-[#334155] uppercase">
            Pipeline Blocks (Hop-by-Hop)
          </h2>
          <span className="font-mono-tabular rounded bg-[#F1F5F9] px-1.5 py-0.5 text-[10.5px] font-semibold text-[#475569]">
            {blocks.length}
          </span>
        </div>
        <span className="text-[11.5px] text-[#94A3B8]">
          支持整串一键熔断或针对任意单跳精准暂停 / 断网 / 403 阻断
        </span>
      </div>

      <div className="flex flex-col gap-3">
        {blocks.map((block) => {
          const blockBusy = busyActionKey === `blockWholePipeline:${block.id}`;
          return (
            <div
              key={block.id}
              className={`rounded-xl border p-3 ${
                block.blocked
                  ? "border-red-300 bg-red-50/25"
                  : "border-[#E2E8F0] bg-[#F8FAFC]/60"
              }`}
            >
              {/* Block Header */}
              <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 text-[11.5px]">
                  <span className="font-mono-tabular font-semibold text-[#0F172A]">
                    {block.hopCount} Hops
                  </span>
                  {block.hasDockerHop && (
                    <span className="rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-semibold text-sky-800">
                      Docker Chain
                    </span>
                  )}
                  <span className="font-mono-tabular text-[#64748B]">
                    {block.activeConnCount} active conn · Target:{" "}
                    <strong className="text-[#334155]">
                      {block.finalTarget}
                    </strong>
                  </span>
                </div>

                <button
                  type="button"
                  disabled={blockBusy}
                  onClick={() =>
                    void onControlHop({
                      kind: "blockWholePipeline",
                      targetId: block.id,
                      appGroupId: block.appGroupId,
                      enable: !block.blocked,
                    })
                  }
                  className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition-colors disabled:opacity-50 ${
                    block.blocked
                      ? "border border-emerald-300 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                      : "bg-red-600 text-white hover:bg-red-700"
                  }`}
                >
                  {blockBusy
                    ? "执行中..."
                    : block.blocked
                      ? "恢复整条链路"
                      : "Block 整条链路"}
                </button>
              </div>

              {/* Horizontal Hop-by-Hop Blocks */}
              <div className="flex items-stretch gap-2 overflow-x-auto pb-1">
                {block.hops.map((hop, idx) => {
                  const meta = HOP_KIND_META[hop.kind];
                  const hasLiveRate =
                    hop.txBytesPerSec > 0 || hop.rxBytesPerSec > 0;

                  const stopKey =
                    hop.pid !== null ? `processStop:${hop.pid}` : "";
                  const pauseKey = hop.containerId
                    ? `dockerPause:${hop.containerId}`
                    : "";
                  const netKey = hop.containerId
                    ? `dockerNetDisconnect:${hop.containerId}`
                    : "";
                  const routeTarget = deriveRouterTargetId(hop);
                  const routeKey = `routerBlockTarget:${routeTarget}`;

                  return (
                    <React.Fragment key={`${block.id}-${hop.id}-${idx}`}>
                      <div
                        className={`flex min-w-[205px] max-w-[250px] shrink-0 flex-col justify-between rounded-lg border bg-white p-2.5 ${
                          hop.blockedOrPaused || hop.networkDisconnected
                            ? "border-red-300 bg-red-50/30"
                            : meta.borderClass
                        }`}
                      >
                        <div>
                          <div className="flex items-center justify-between gap-1.5">
                            <span
                              className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${meta.badgeClass}`}
                            >
                              Hop {idx + 1} · {meta.badge}
                            </span>
                            {hop.listenPort !== null && (
                              <span className="font-mono-tabular text-[10.5px] font-semibold text-[#475569]">
                                :{hop.listenPort}
                              </span>
                            )}
                          </div>

                          <div className="mt-1.5 truncate text-[12.5px] font-bold text-[#0F172A]">
                            {hop.label}
                          </div>
                          <div className="font-mono-tabular mt-0.5 truncate text-[10.5px] text-[#64748B]">
                            {hop.detail}
                          </div>

                          <div className="font-mono-tabular mt-1.5 flex items-center gap-2 text-[10.5px]">
                            {hasLiveRate ? (
                              <>
                                <span className="font-semibold text-emerald-700">
                                  ↑{formatRate(hop.txBytesPerSec)}
                                </span>
                                <span className="font-semibold text-blue-700">
                                  ↓{formatRate(hop.rxBytesPerSec)}
                                </span>
                              </>
                            ) : (
                              <span className="text-[#94A3B8]">idle</span>
                            )}
                            {hop.blockedOrPaused && (
                              <span className="rounded bg-red-100 px-1.5 py-0.2 text-[9.5px] font-semibold text-red-700">
                                已熔断/挂起
                              </span>
                            )}
                            {hop.networkDisconnected && (
                              <span className="rounded bg-amber-100 px-1.5 py-0.2 text-[9.5px] font-semibold text-amber-800">
                                已断网
                              </span>
                            )}
                          </div>
                        </div>

                        {/* Per-Hop Control Actions */}
                        <div className="mt-2.5 flex flex-wrap items-center gap-1.5 border-t border-[#F1F5F9] pt-2">
                          {(hop.kind === "hostProcess" ||
                            hop.kind === "localRelay") &&
                            hop.pid !== null && (
                              <button
                                type="button"
                                disabled={busyActionKey === stopKey}
                                onClick={() =>
                                  void onControlHop({
                                    kind: "processStop",
                                    targetId: String(hop.pid),
                                    appGroupId: block.appGroupId,
                                    enable: !hop.blockedOrPaused,
                                  })
                                }
                                className={`rounded border px-2 py-0.5 text-[10.5px] font-semibold transition-colors disabled:opacity-50 ${
                                  hop.blockedOrPaused
                                    ? "border-emerald-300 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                                    : "border-[#E2E8F0] bg-[#F8FAFC] text-[#334155] hover:border-red-300 hover:bg-red-50 hover:text-red-700"
                                }`}
                              >
                                {hop.blockedOrPaused ? "CONT" : "STOP"}
                              </button>
                            )}

                          {hop.kind === "dockerContainer" &&
                            hop.containerId && (
                              <>
                                <button
                                  type="button"
                                  disabled={busyActionKey === pauseKey}
                                  onClick={() =>
                                    void onControlHop({
                                      kind: "dockerPause",
                                      targetId: hop.containerId!,
                                      appGroupId: block.appGroupId,
                                      enable: !hop.blockedOrPaused,
                                    })
                                  }
                                  className={`rounded border px-2 py-0.5 text-[10.5px] font-semibold transition-colors disabled:opacity-50 ${
                                    hop.blockedOrPaused
                                      ? "border-emerald-300 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                                      : "border-[#E2E8F0] bg-[#F8FAFC] text-[#334155] hover:border-red-300 hover:bg-red-50 hover:text-red-700"
                                  }`}
                                >
                                  {hop.blockedOrPaused
                                    ? "Unpause"
                                    : "Docker Pause"}
                                </button>

                                <button
                                  type="button"
                                  disabled={busyActionKey === netKey}
                                  onClick={() =>
                                    void onControlHop({
                                      kind: "dockerNetDisconnect",
                                      targetId: hop.containerId!,
                                      appGroupId: block.appGroupId,
                                      enable: !hop.networkDisconnected,
                                    })
                                  }
                                  className={`rounded border px-2 py-0.5 text-[10.5px] font-semibold transition-colors disabled:opacity-50 ${
                                    hop.networkDisconnected
                                      ? "border-emerald-300 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                                      : "border-amber-200 bg-amber-50/70 text-amber-800 hover:bg-amber-100"
                                  }`}
                                >
                                  {hop.networkDisconnected ? "重连网络" : "断网"}
                                </button>
                              </>
                            )}

                          {(hop.kind === "localRouter" ||
                            hop.kind === "remoteEndpoint") && (
                            <button
                              type="button"
                              disabled={busyActionKey === routeKey}
                              onClick={() =>
                                void onControlHop({
                                  kind: "routerBlockTarget",
                                  targetId: routeTarget,
                                  appGroupId: block.appGroupId,
                                  enable: !hop.blockedOrPaused,
                                })
                              }
                              className={`rounded border px-2 py-0.5 text-[10.5px] font-semibold transition-colors disabled:opacity-50 ${
                                hop.blockedOrPaused
                                  ? "border-emerald-300 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                                  : "border-[#E2E8F0] bg-[#F8FAFC] text-[#334155] hover:border-red-300 hover:bg-red-50 hover:text-red-700"
                              }`}
                            >
                              {hop.blockedOrPaused ? "恢复放行" : "403 Block"}
                            </button>
                          )}

                          {hop.probeEnvHint && (
                            <button
                              type="button"
                              onClick={() => void handleCopyProbe(hop)}
                              title={hop.probeEnvHint}
                              className="rounded border border-sky-200 bg-sky-50 px-2 py-0.5 text-[10.5px] font-semibold text-sky-700 hover:bg-sky-100"
                            >
                              {copiedHopId === hop.id
                                ? "已复制探针参数"
                                : "复制探针参数"}
                            </button>
                          )}
                        </div>
                      </div>

                      {idx < block.hops.length - 1 && (
                        <div className="flex shrink-0 items-center text-[13px] font-bold text-[#94A3B8]">
                          ──▶
                        </div>
                      )}
                    </React.Fragment>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
};
