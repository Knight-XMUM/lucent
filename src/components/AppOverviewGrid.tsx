import React, { useState } from "react";
import type {
  ApiTrafficRecord,
  AppGroupNode,
  ChainHopAction,
  RoutingProvider,
} from "../types/monitor";
import type { Locale } from "../utils/i18n";
import {
  ConfirmActionDialog,
  type ConfirmActionDetail,
} from "./ConfirmActionDialog";
import {
  describePipelineTargets,
  pipelineCanBlockWithoutProcessFreeze,
} from "./PipelineBlockStrip";

interface AppOverviewGridProps {
  listenAddr: string;
  appGroups: AppGroupNode[];
  recentTraffic: ApiTrafficRecord[];
  providers: RoutingProvider[];
  busyActionKey: string | null;
  processFreezeSupported?: boolean;
  locale?: Locale;
  onSelectApp: (appGroupId: string) => void;
  onOpenProviders: () => void;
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

function formatMb(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export const AppOverviewGrid: React.FC<AppOverviewGridProps> = ({
  listenAddr,
  appGroups,
  recentTraffic,
  providers,
  busyActionKey,
  processFreezeSupported = true,
  locale = "zh",
  onSelectApp,
  onOpenProviders,
  onControlHop,
}) => {
  const isEn = locale === "en";
  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirm | null>(
    null
  );

  const defaultProvider =
    providers.find((p) => p.isDefault) ?? providers[0] ?? null;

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
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2 px-0.5">
        <div>
          <h1 className="text-[15px] font-bold tracking-tight text-[#0F172A]">
            Active AI Software{" "}
            <span className="font-mono-tabular font-semibold text-[#64748B]">
              ({appGroups.length})
            </span>
          </h1>
          <p className="text-[12px] text-[#64748B]">
            {isEn
              ? "Groups host processes, multi-hop local relays & Docker containers per AI app · Click any card to inspect hop-by-hop controls"
              : "按软件聚合本机进程、多跳本地转发与 Docker 容器链路 · 点击任意卡片下钻查看逐跳积木块与明细"}
          </p>
        </div>

        {recentTraffic.length > 0 && (
          <span className="font-mono-tabular rounded-full border border-[#E2E8F0] bg-white px-3 py-1 text-[11.5px] font-medium text-[#334155]">
            {isEn ? (
              <>
                Local Router logged{" "}
                <strong className="text-[#0F172A]">{recentTraffic.length}</strong>{" "}
                API requests
              </>
            ) : (
              <>
                Local Router 已记录{" "}
                <strong className="text-[#0F172A]">{recentTraffic.length}</strong>{" "}
                次 API 请求
              </>
            )}
          </span>
        )}
      </div>

      {appGroups.length === 0 ? (
        <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-white px-6 py-14 text-center">
          <p className="text-[13.5px] font-semibold text-[#334155]">
            {isEn
              ? "No active AI software processes or containers detected"
              : "当前未检测到活跃 AI 软件进程或容器"}
          </p>
          <p className="mt-1.5 text-[12px] text-[#64748B]">
            {isEn
              ? "Launch Claude / Cursor / DeepSeek / Ollama / Gemini or an AI Docker stack to monitor live, or point your client Base URL to "
              : "启动 Claude / Cursor / DeepSeek / Ollama / Gemini 或 AI Docker 容器后将自动实时呈现；也可将客户端 Base URL 指向 "}
            <code className="font-mono-tabular rounded bg-[#F1F5F9] px-1.5 py-0.5 font-semibold text-[#0F172A]">
              {defaultProvider?.localBaseUrl ??
                `http://${listenAddr}/p/openrouter`}
            </code>
          </p>
          <button
            type="button"
            onClick={onOpenProviders}
            className="mt-4 rounded-lg border border-[#111827] bg-white px-3.5 py-1.5 text-[12px] font-semibold text-[#111827] hover:bg-[#111827] hover:text-white"
          >
            {isEn ? "View Provider Routes" : "查看 Providers 路由地址"}
          </button>
        </div>
      ) : (
        <div className="flex flex-col gap-2.5">
          {appGroups.map((app) => {
            const isActive = app.txBytesPerSec > 0 || app.rxBytesPerSec > 0;
            const isRouter = app.primaryVia === "router";
            const hasAutoResumeCountdown =
              app.autoResumeRemainingSecs != null &&
              app.autoResumeRemainingSecs > 0;
            const lineColor = app.burstAlert
              ? "#DC2626"
              : isActive
                ? isRouter
                  ? "#059669"
                  : "#2563EB"
                : "#CBD5E1";

            const primaryBlock = app.pipelineBlocks[0] ?? null;
            const pipelineBlocked =
              primaryBlock?.blocked || app.anyStopped;
            const primaryBlockActionSupported = primaryBlock
              ? processFreezeSupported ||
                pipelineCanBlockWithoutProcessFreeze(primaryBlock)
              : processFreezeSupported;
            const blockActionKey = primaryBlock
              ? `blockWholePipeline:${primaryBlock.id}`
              : app.pids[0] !== undefined
                ? `processStop:${app.pids[0]}`
                : "";
            const isBlockBusy =
              blockActionKey !== "" && busyActionKey === blockActionKey;

            const executeImmediateRestore = (e: React.MouseEvent) => {
              e.stopPropagation();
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
                    h.kind === "dockerContainer" &&
                    h.blockedOrPaused &&
                    h.containerId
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
              const stoppedProcHop = app.pipelineBlocks
                .flatMap((b) => b.hops)
                .find((h) => h.blockedOrPaused && h.pid !== null);
              if (stoppedProcHop?.pid !== undefined && stoppedProcHop.pid !== null) {
                void onControlHop({
                  kind: "processStop",
                  targetId: String(stoppedProcHop.pid),
                  appGroupId: app.id,
                  enable: false,
                });
                return;
              }
              if (app.pids[0] !== undefined) {
                void onControlHop({
                  kind: "processStop",
                  targetId: String(app.pids[0]),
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

            const handleQuickFreezeOrBlock = (e: React.MouseEvent) => {
              e.stopPropagation();
              if (pipelineBlocked) {
                executeImmediateRestore(e);
                return;
              }
              if (primaryBlock) {
                setPendingConfirm({
                  title: isEn
                    ? `Block / Pause ${app.name} pipeline?`
                    : `确认冻结 / 阻断 ${app.name} 链路？`,
                  description: isEn
                    ? "Applies a reversible pause or 403 block on this app's primary pipeline, which may interrupt active requests."
                    : "将对该应用的主链路执行可逆熔断或阻断，可能中断当前正在进行的请求。",
                  details: [
                    { label: isEn ? "App" : "应用名称", value: app.name },
                    ...describePipelineTargets(primaryBlock, locale),
                  ],
                  note: isEn
                    ? "All process and container controls are reversible and automatically restored when Lucent exits."
                    : "进程挂起与容器控制均为可逆操作，退出 Lucent 后将自动恢复。",
                  confirmLabel: isEn ? "Confirm Block" : "确认阻断链路",
                  tone: "danger",
                  action: {
                    kind: "blockWholePipeline",
                    targetId: primaryBlock.id,
                    appGroupId: app.id,
                    enable: true,
                  },
                });
              } else if (app.pids[0] !== undefined) {
                setPendingConfirm({
                  title: isEn
                    ? `Pause ${app.name} process?`
                    : `确认冻结 ${app.name} 进程？`,
                  description: isEn
                    ? "Pauses process execution and outbound network transfers until you click Resume."
                    : "将暂停该进程的执行与网络传输，直到您点击恢复。",
                  details: [
                    { label: isEn ? "App" : "应用名称", value: app.name },
                    {
                      label: "PID",
                      value: String(app.pids[0]),
                      mono: true,
                    },
                  ],
                  note: isEn
                    ? "Reversible in 1 click; also auto-resumed whenever Lucent exits."
                    : "该操作可随时一键恢复；退出 Lucent 时也会自动恢复进程运行。",
                  confirmLabel: isEn ? "Confirm Pause" : "确认冻结",
                  tone: "danger",
                  action: {
                    kind: "processStop",
                    targetId: String(app.pids[0]),
                    appGroupId: app.id,
                    enable: true,
                  },
                });
              }
            };

            const handleRightBlockChain = (e: React.MouseEvent) => {
              e.stopPropagation();
              if (!primaryBlock) return;
              if (primaryBlock.blocked) {
                void onControlHop({
                  kind: "blockWholePipeline",
                  targetId: primaryBlock.id,
                  appGroupId: app.id,
                  enable: false,
                });
                return;
              }
              setPendingConfirm({
                title: isEn
                  ? `Block entire ${app.name} pipeline?`
                  : `确认 Block ${app.name} 整条链路？`,
                description: isEn
                  ? "Pauses the primary control hop or enables a 403 route block on this pipeline."
                  : "将对该应用主链路的控制点执行熔断或 403 阻断，可能中断正在进行的任务。",
                details: [
                  { label: isEn ? "App" : "应用名称", value: app.name },
                  ...describePipelineTargets(primaryBlock, locale),
                ],
                note: isEn
                  ? "All host process pauses and Docker container controls are reversible and auto-restored when Lucent exits."
                  : "宿主机进程挂起与 Docker 容器暂停均为可逆操作，退出 Lucent 后将自动恢复。",
                confirmLabel: isEn ? "Confirm Block Chain" : "确认 Block 链路",
                tone: "danger",
                action: {
                  kind: "blockWholePipeline",
                  targetId: primaryBlock.id,
                  appGroupId: app.id,
                  enable: true,
                },
              });
            };

            return (
              <div
                key={app.id}
                role="button"
                tabIndex={0}
                onClick={() => onSelectApp(app.id)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelectApp(app.id);
                  }
                }}
                className={`group grid cursor-pointer grid-cols-1 items-center gap-3 rounded-xl border bg-white px-5 py-4 text-left transition-all hover:border-[#111827] hover:shadow-xs lg:grid-cols-[minmax(275px,1.25fr)_54px_minmax(200px,0.95fr)_54px_minmax(240px,1.15fr)_24px] lg:gap-0 ${
                  app.burstAlert
                    ? "border-red-400 bg-red-50/20 ring-1 ring-red-200"
                    : app.anyStopped || pipelineBlocked || hasAutoResumeCountdown
                      ? "border-amber-300 bg-amber-50/20"
                      : isActive
                        ? "border-emerald-200"
                        : "border-[#E2E8F0]"
                }`}
              >
                {/* Left: Software Name + Badges + Tasks + CPU/RAM + Live TX/RX */}
                <div className="min-w-0 pr-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span
                      className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                        app.burstAlert
                          ? "animate-pulse bg-red-600"
                          : app.anyStopped || hasAutoResumeCountdown
                            ? "bg-amber-500"
                            : isActive
                              ? "animate-pulse bg-emerald-600"
                              : isRouter
                                ? "bg-emerald-600"
                                : "bg-blue-500"
                      }`}
                    />
                    <span className="truncate text-[14.5px] font-bold tracking-tight text-[#0F172A]">
                      {app.name}
                    </span>

                    {app.isDockerStack && (
                      <span className="shrink-0 rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-semibold text-sky-800">
                        Docker Stack
                      </span>
                    )}

                    <span className="font-mono-tabular shrink-0 rounded bg-[#F1F5F9] px-1.5 py-0.5 text-[10.5px] font-semibold text-[#475569]">
                      {app.pids.length}{" "}
                      {app.isDockerStack
                        ? "ctr"
                        : app.pids.length === 1
                          ? "task"
                          : "tasks"}
                    </span>
                  </div>

                  <div className="font-mono-tabular mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 pl-4 text-[11.5px] text-[#64748B]">
                    <span>{formatMem(app.memoryMb)}</span>
                    <span>{app.cpuUsagePct.toFixed(1)}% CPU</span>
                    {isActive ? (
                      <span className="flex items-center gap-1.5 font-semibold">
                        <span className="text-emerald-700">
                          ↑{formatRate(app.txBytesPerSec)}
                        </span>
                        <span className="text-blue-700">
                          ↓{formatRate(app.rxBytesPerSec)}
                        </span>
                      </span>
                    ) : (
                      <span className="text-[#94A3B8]">idle</span>
                    )}
                  </div>

                  {hasAutoResumeCountdown && (
                    <div className="mt-2 flex flex-wrap items-center gap-2 pl-4">
                      <span className="font-mono-tabular inline-flex items-center gap-1 rounded-full bg-amber-100 px-2 py-0.5 text-[10.5px] font-bold text-amber-800 ring-1 ring-amber-200">
                        {isEn
                          ? `Auto-Frozen · resumes in ${app.autoResumeRemainingSecs}s`
                          : `自动冻结 · ${app.autoResumeRemainingSecs}s 后恢复`}
                      </span>
                      <button
                        type="button"
                        disabled={isBlockBusy}
                        onClick={executeImmediateRestore}
                        className="rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-[10.5px] font-semibold text-emerald-700 hover:bg-emerald-100 disabled:opacity-50"
                      >
                        {isBlockBusy ? "..." : isEn ? "Resume Now" : "立即恢复"}
                      </button>
                    </div>
                  )}

                  {app.burstAlert && (
                    <div className="mt-2 flex items-center gap-2 pl-4">
                      <span className="font-mono-tabular inline-flex items-center gap-1 rounded-full bg-red-100 px-2 py-0.5 text-[10.5px] font-bold text-red-700">
                        {isEn
                          ? `10s Burst Upload ${formatMb(app.burstTxBytes10s)}`
                          : `10s 突发上传 ${formatMb(app.burstTxBytes10s)}`}
                      </span>
                      <button
                        type="button"
                        disabled={isBlockBusy || !primaryBlockActionSupported}
                        title={
                          primaryBlockActionSupported
                            ? undefined
                            : isEn
                              ? "Local process pause/resume is not supported on this OS"
                              : "当前系统暂不支持暂停或恢复本地进程"
                        }
                        onClick={handleQuickFreezeOrBlock}
                        className="rounded bg-red-600 px-2 py-0.5 text-[10.5px] font-semibold text-white hover:bg-red-700 disabled:cursor-not-allowed disabled:opacity-45"
                      >
                        {pipelineBlocked
                          ? isEn
                            ? "Resume"
                            : "恢复"
                          : isEn
                            ? "Freeze"
                            : "冻结"}
                      </button>
                    </div>
                  )}
                </div>

                {/* Connector 1 */}
                <div className="hidden items-center justify-center lg:flex">
                  <svg
                    viewBox="0 0 54 20"
                    className="h-5 w-13.5"
                    fill="none"
                    aria-hidden="true"
                  >
                    <path
                      d="M 2 10 L 48 10"
                      stroke={lineColor}
                      strokeWidth={isActive || app.burstAlert ? 2 : 1.5}
                      strokeDasharray={
                        isActive || app.burstAlert ? "5 3" : undefined
                      }
                      className={
                        isActive || app.burstAlert
                          ? "flow-edge-active"
                          : undefined
                      }
                    />
                    <path
                      d="M 43 6 L 49 10 L 43 14"
                      stroke={lineColor}
                      strokeWidth="1.6"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                </div>

                {/* Middle: Chained Pipeline Pills OR Single-Hop Gateway/Direct Badge */}
                <div className="flex items-center lg:justify-center">
                  {app.hasChainedBlock && app.chainSummary.length > 0 ? (
                    <div className="flex flex-wrap items-center justify-center gap-1 rounded-lg border border-amber-200 bg-amber-50/40 px-2.5 py-1.5">
                      {app.chainSummary.map((hopLabel, idx) => (
                        <React.Fragment key={`${app.id}-chain-${idx}`}>
                          <span className="font-mono-tabular rounded bg-white px-1.5 py-0.5 text-[10.5px] font-semibold text-[#0F172A] shadow-2xs ring-1 ring-[#E2E8F0]">
                            {hopLabel}
                          </span>
                          {idx < app.chainSummary.length - 1 && (
                            <span className="text-[10.5px] font-bold text-[#94A3B8]">
                              ➔
                            </span>
                          )}
                        </React.Fragment>
                      ))}
                    </div>
                  ) : (
                    <div
                      className={`flex flex-col items-start rounded-lg px-3 py-1.5 lg:items-center ${
                        isRouter
                          ? "border-[1.6px] border-[#111827] bg-white"
                          : "border border-[#CBD5E1] bg-[#F8FAFC]"
                      }`}
                    >
                      <span className="text-[12px] font-bold text-[#0F172A]">
                        {isRouter ? "Local Router" : "Direct TCP"}
                      </span>
                      <span className="font-mono-tabular text-[10.5px] text-[#64748B]">
                        {isRouter
                          ? listenAddr
                          : `${app.activeConnCount} active conn`}
                      </span>
                    </div>
                  )}
                </div>

                {/* Connector 2 */}
                <div className="hidden items-center justify-center lg:flex">
                  <svg
                    viewBox="0 0 54 20"
                    className="h-5 w-13.5"
                    fill="none"
                    aria-hidden="true"
                  >
                    <path
                      d="M 2 10 L 48 10"
                      stroke={lineColor}
                      strokeWidth={isActive || app.burstAlert ? 2 : 1.5}
                      strokeDasharray={
                        isActive || app.burstAlert ? "5 3" : undefined
                      }
                      className={
                        isActive || app.burstAlert
                          ? "flow-edge-active"
                          : undefined
                      }
                    />
                    <path
                      d="M 43 6 L 49 10 L 43 14"
                      stroke={lineColor}
                      strokeWidth="1.6"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </svg>
                </div>

                {/* Right: Primary Target (+M) + Optional Block Chain Button */}
                <div className="flex min-w-0 items-center justify-between gap-2 pl-0 lg:pl-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono-tabular truncate text-[12.5px] font-semibold text-[#0F172A]">
                        {app.primaryTarget}
                      </span>
                      {app.extraTargetCount > 0 && (
                        <span className="font-mono-tabular shrink-0 rounded-full bg-[#F1F5F9] px-2 py-0.5 text-[10.5px] font-semibold text-[#475569]">
                          +{app.extraTargetCount}
                        </span>
                      )}
                    </div>
                    <div className="font-mono-tabular mt-1 flex items-center gap-2.5 text-[11px] text-[#64748B]">
                      <span>{app.activeConnCount} conn</span>
                      {app.routedReqCount > 0 && (
                        <span className="text-emerald-700">
                          {app.routedReqCount} routed req
                        </span>
                      )}
                    </div>
                  </div>

                  {app.hasChainedBlock && primaryBlock && (
                    <button
                      type="button"
                      disabled={isBlockBusy || !primaryBlockActionSupported}
                      title={
                        primaryBlockActionSupported
                          ? undefined
                          : isEn
                            ? "Local process pause/resume is unsupported on this OS; use 403 route blocking or Docker controls"
                            : "当前系统暂不支持暂停或恢复本地进程；请改用本地路由 403 阻断或 Docker 控制"
                      }
                      onClick={handleRightBlockChain}
                      className={`shrink-0 rounded-md px-2 py-1 text-[10.5px] font-semibold transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
                        primaryBlock.blocked
                          ? "border border-emerald-300 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                          : "border border-red-200 bg-red-50 text-red-700 hover:bg-red-600 hover:text-white"
                      }`}
                    >
                      {isBlockBusy
                        ? "..."
                        : primaryBlock.blocked
                          ? isEn
                            ? "Resume"
                            : "恢复"
                          : isEn
                            ? "Block Chain"
                            : "Block 链路"}
                    </button>
                  )}
                </div>

                {/* Drill-down Chevron */}
                <div className="hidden justify-end text-[14px] font-semibold text-[#94A3B8] transition-transform group-hover:translate-x-0.5 group-hover:text-[#0F172A] lg:flex">
                  →
                </div>
              </div>
            );
          })}
        </div>
      )}

      <ConfirmActionDialog
        open={pendingConfirm !== null}
        title={pendingConfirm?.title ?? ""}
        description={pendingConfirm?.description ?? ""}
        details={pendingConfirm?.details}
        note={pendingConfirm?.note}
        confirmLabel={pendingConfirm?.confirmLabel ?? (isEn ? "Confirm" : "确认")}
        locale={locale}
        tone={pendingConfirm?.tone ?? "danger"}
        busy={confirmBusy}
        onConfirm={handleConfirmExecute}
        onCancel={() => setPendingConfirm(null)}
      />
    </div>
  );
};
