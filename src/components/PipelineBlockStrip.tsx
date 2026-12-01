import React, { useState } from "react";
import type {
  ChainHop,
  ChainHopAction,
  HopKind,
  PipelineBlock,
} from "../types/monitor";
import {
  ConfirmActionDialog,
  type ConfirmActionDetail,
} from "./ConfirmActionDialog";

interface PipelineBlockStripProps {
  blocks: PipelineBlock[];
  busyActionKey: string | null;
  processFreezeSupported?: boolean;
  onControlHop: (action: ChainHopAction) => Promise<void>;
}

interface PendingConfirm {
  title: string;
  description: string;
  details: ConfirmActionDetail[];
  note?: string;
  confirmLabel: string;
  tone?: "danger" | "warning";
  action: ChainHopAction;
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

export function deriveRouterTargetId(hop: ChainHop): string | null {
  const explicit = hop.routerTarget?.trim();
  if (explicit) {
    return explicit;
  }
  if (hop.id.startsWith("prov:")) {
    const stripped = hop.id.slice("prov:".length).trim();
    return stripped || null;
  }
  if (hop.id.startsWith("ep:")) {
    const stripped = hop.id.slice("ep:".length).trim();
    return stripped || null;
  }
  return null;
}

export function describePipelineTargets(
  block: PipelineBlock
): ConfirmActionDetail[] {
  const details: ConfirmActionDetail[] = [];

  const dockerHop = block.hops.find(
    (h) => h.kind === "dockerContainer" && h.containerId
  );
  const routerHop = block.hops.find(
    (h) =>
      (h.kind === "localRouter" || h.kind === "remoteEndpoint") &&
      deriveRouterTargetId(h) !== null
  );
  const relayHop = block.hops.find(
    (h) => h.kind === "localRelay" && h.pid !== null
  );
  const hostHop = block.hops.find(
    (h) => h.kind === "hostProcess" && h.pid !== null
  );

  if (dockerHop && dockerHop.containerId) {
    details.push({
      label: "控制目标 (Docker)",
      value: `${dockerHop.label} (${dockerHop.containerId.slice(0, 12)})`,
      mono: true,
    });
  } else if (routerHop) {
    const resolved = deriveRouterTargetId(routerHop);
    if (resolved) {
      details.push({
        label: "路由阻断目标",
        value: resolved,
        mono: true,
      });
    }
  } else if (relayHop && relayHop.pid !== null) {
    details.push({
      label: "控制目标 (中继 PID)",
      value: `${relayHop.label} (PID ${relayHop.pid})`,
      mono: true,
    });
  } else if (hostHop && hostHop.pid !== null) {
    details.push({
      label: "控制目标 (宿主机 PID)",
      value: `${hostHop.label} (PID ${hostHop.pid})`,
      mono: true,
    });
  }

  const allRouterTargets = Array.from(
    new Set(
      block.hops
        .map((h) => deriveRouterTargetId(h))
        .filter((t): t is string => t !== null)
    )
  );
  if (allRouterTargets.length > 0 && !details.some((d) => d.label === "路由阻断目标")) {
    details.push({
      label: "关联路由目标",
      value: allRouterTargets.join(", "),
      mono: true,
    });
  }

  if (hostHop && hostHop.pid !== null && !details.some((d) => d.value.includes(`PID ${hostHop.pid}`))) {
    details.push({
      label: "关联进程",
      value: `${hostHop.label} (PID ${hostHop.pid})`,
      mono: true,
    });
  }

  details.push({
    label: "链路终点",
    value: block.finalTarget,
    mono: true,
  });

  return details;
}

export function pipelineCanBlockWithoutProcessFreeze(
  block: PipelineBlock
): boolean {
  return block.hops.some(
    (h) =>
      (h.kind === "dockerContainer" && Boolean(h.containerId)) ||
      ((h.kind === "localRouter" || h.kind === "remoteEndpoint") &&
        deriveRouterTargetId(h) !== null)
  );
}

export const PipelineBlockStrip: React.FC<PipelineBlockStripProps> = ({
  blocks,
  busyActionKey,
  processFreezeSupported = true,
  onControlHop,
}) => {
  const [copiedHopId, setCopiedHopId] = useState<string | null>(null);
  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirm | null>(
    null
  );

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

  const confirmBusy =
    pendingConfirm !== null &&
    busyActionKey ===
      `${pendingConfirm.action.kind}:${pendingConfirm.action.targetId}`;

  const handleConfirmExecute = async () => {
    if (!pendingConfirm) return;
    const action = pendingConfirm.action;
    try {
      await onControlHop(action);
    } finally {
      setPendingConfirm(null);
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
          const blockActionSupported =
            processFreezeSupported ||
            pipelineCanBlockWithoutProcessFreeze(block);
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
                  disabled={blockBusy || !blockActionSupported}
                  title={
                    blockActionSupported
                      ? undefined
                      : "当前系统暂不支持暂停或恢复本地进程；请改用本地路由 403 阻断或 Docker 控制"
                  }
                  onClick={() => {
                    if (!blockActionSupported) return;
                    const action: ChainHopAction = {
                      kind: "blockWholePipeline",
                      targetId: block.id,
                      appGroupId: block.appGroupId,
                      enable: !block.blocked,
                    };
                    if (block.blocked) {
                      void onControlHop(action);
                    } else {
                      setPendingConfirm({
                        title: "确认阻断整条链路？",
                        description:
                          "将对当前链路最高精度的可逆控制点执行熔断或阻断，可能中断正在进行的 AI 请求或任务。",
                        details: describePipelineTargets(block),
                        note: "宿主机进程挂起与 Docker 容器暂停/断网均为可逆操作，退出 Lucent 后将自动恢复。",
                        confirmLabel: "确认 Block 整条链路",
                        tone: "danger",
                        action,
                      });
                    }
                  }}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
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
                  const routeKey = routeTarget
                    ? `routerBlockTarget:${routeTarget}`
                    : "";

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
                                disabled={
                                  busyActionKey === stopKey ||
                                  !processFreezeSupported
                                }
                                title={
                                  processFreezeSupported
                                    ? hop.blockedOrPaused
                                      ? "点击恢复该进程运行"
                                      : "点击暂停该进程及网络通信"
                                    : "当前系统暂不支持暂停或恢复本地进程"
                                }
                                onClick={() => {
                                  if (!processFreezeSupported) return;
                                  const action: ChainHopAction = {
                                    kind: "processStop",
                                    targetId: String(hop.pid),
                                    appGroupId: block.appGroupId,
                                    enable: !hop.blockedOrPaused,
                                  };
                                  if (hop.blockedOrPaused) {
                                    void onControlHop(action);
                                  } else {
                                    setPendingConfirm({
                                      title: "确认暂停进程？",
                                      description:
                                        "暂停后该进程将立即停止执行及所有网络收发，直到您点击恢复。",
                                      details: [
                                        {
                                          label: "进程名称",
                                          value: hop.label,
                                        },
                                        {
                                          label: "PID",
                                          value: String(hop.pid),
                                          mono: true,
                                        },
                                      ],
                                      note: "该操作可随时一键恢复；退出 Lucent 时也会自动恢复进程运行。",
                                      confirmLabel: "确认暂停",
                                      tone: "danger",
                                      action,
                                    });
                                  }
                                }}
                                className={`rounded border px-2 py-0.5 text-[10.5px] font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
                                  hop.blockedOrPaused
                                    ? "border-emerald-300 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                                    : "border-[#E2E8F0] bg-[#F8FAFC] text-[#334155] hover:border-red-300 hover:bg-red-50 hover:text-red-700"
                                }`}
                              >
                                {hop.blockedOrPaused ? "恢复" : "暂停"}
                              </button>
                            )}

                          {hop.kind === "dockerContainer" &&
                            hop.containerId && (
                              <>
                                <button
                                  type="button"
                                  disabled={busyActionKey === pauseKey}
                                  onClick={() => {
                                    const containerId = hop.containerId!;
                                    const action: ChainHopAction = {
                                      kind: "dockerPause",
                                      targetId: containerId,
                                      appGroupId: block.appGroupId,
                                      enable: !hop.blockedOrPaused,
                                    };
                                    if (hop.blockedOrPaused) {
                                      void onControlHop(action);
                                    } else {
                                      setPendingConfirm({
                                        title: "确认暂停 Docker 容器？",
                                        description:
                                          "将执行 docker pause 冻结该容器内所有进程，正在运行的请求会立即停滞。",
                                        details: [
                                          {
                                            label: "容器名称",
                                            value: hop.label,
                                          },
                                          {
                                            label: "Container ID",
                                            value: containerId,
                                            mono: true,
                                          },
                                          ...(hop.containerNetwork
                                            ? [
                                                {
                                                  label: "所属网络",
                                                  value: hop.containerNetwork,
                                                  mono: true,
                                                },
                                              ]
                                            : []),
                                        ],
                                        note: "退出 Lucent 后将自动 unpause 恢复该容器运行。",
                                        confirmLabel: "确认 Docker Pause",
                                        tone: "danger",
                                        action,
                                      });
                                    }
                                  }}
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
                                  onClick={() => {
                                    const containerId = hop.containerId!;
                                    const action: ChainHopAction = {
                                      kind: "dockerNetDisconnect",
                                      targetId: containerId,
                                      appGroupId: block.appGroupId,
                                      enable: !hop.networkDisconnected,
                                    };
                                    if (hop.networkDisconnected) {
                                      void onControlHop(action);
                                    } else {
                                      setPendingConfirm({
                                        title: "确认断开容器网络？",
                                        description:
                                          "将把该容器从当前 Docker 网络断开，切断其所有出站与入站连接。",
                                        details: [
                                          {
                                            label: "容器名称",
                                            value: hop.label,
                                          },
                                          {
                                            label: "Container ID",
                                            value: containerId,
                                            mono: true,
                                          },
                                          {
                                            label: "Docker 网络",
                                            value:
                                              hop.containerNetwork ?? "默认网络",
                                            mono: true,
                                          },
                                        ],
                                        note: "退出 Lucent 后将自动重新连接该容器网络。",
                                        confirmLabel: "确认断网",
                                        tone: "warning",
                                        action,
                                      });
                                    }
                                  }}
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
                            hop.kind === "remoteEndpoint") &&
                            routeTarget !== null && (
                              <button
                                type="button"
                                disabled={busyActionKey === routeKey}
                                onClick={() => {
                                  const action: ChainHopAction = {
                                    kind: "routerBlockTarget",
                                    targetId: routeTarget,
                                    appGroupId: block.appGroupId,
                                    enable: !hop.blockedOrPaused,
                                  };
                                  if (hop.blockedOrPaused) {
                                    void onControlHop(action);
                                  } else {
                                    setPendingConfirm({
                                      title: "确认启用 403 路由阻断？",
                                      description:
                                        "Local Router 将对发往该目标的请求直接返回 403 Forbidden，直到您点击「恢复放行」。",
                                      details: [
                                        {
                                          label: "阻断目标",
                                          value: routeTarget,
                                          mono: true,
                                        },
                                        {
                                          label: "节点名称",
                                          value: hop.label,
                                        },
                                      ],
                                      confirmLabel: "确认 403 Block",
                                      tone: "danger",
                                      action,
                                    });
                                  }
                                }}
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

      <ConfirmActionDialog
        open={pendingConfirm !== null}
        title={pendingConfirm?.title ?? ""}
        description={pendingConfirm?.description ?? ""}
        details={pendingConfirm?.details}
        note={pendingConfirm?.note}
        confirmLabel={pendingConfirm?.confirmLabel ?? "确认"}
        tone={pendingConfirm?.tone ?? "danger"}
        busy={confirmBusy}
        onConfirm={handleConfirmExecute}
        onCancel={() => setPendingConfirm(null)}
      />
    </section>
  );
};
