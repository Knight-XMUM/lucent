import React from "react";
import type {
  ApiTrafficRecord,
  AppGroupNode,
  ChainHopAction,
  RoutingProvider,
} from "../types/monitor";

interface AppOverviewGridProps {
  listenAddr: string;
  appGroups: AppGroupNode[];
  recentTraffic: ApiTrafficRecord[];
  providers: RoutingProvider[];
  busyActionKey: string | null;
  onSelectApp: (appGroupId: string) => void;
  onOpenProviders: () => void;
  onControlHop: (action: ChainHopAction) => Promise<void>;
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
  onSelectApp,
  onOpenProviders,
  onControlHop,
}) => {
  const defaultProvider =
    providers.find((p) => p.isDefault) ?? providers[0] ?? null;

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
            按软件聚合本机进程、多跳本地转发与 Docker 容器链路 · 点击任意卡片下钻查看逐跳积木块与明细
          </p>
        </div>

        {recentTraffic.length > 0 && (
          <span className="font-mono-tabular rounded-full border border-[#E2E8F0] bg-white px-3 py-1 text-[11.5px] font-medium text-[#334155]">
            Local Router 已记录{" "}
            <strong className="text-[#0F172A]">{recentTraffic.length}</strong>{" "}
            次 API 请求
          </span>
        )}
      </div>

      {appGroups.length === 0 ? (
        <div className="rounded-xl border border-dashed border-[#CBD5E1] bg-white px-6 py-14 text-center">
          <p className="text-[13.5px] font-semibold text-[#334155]">
            当前未检测到活跃 AI 软件进程或容器
          </p>
          <p className="mt-1.5 text-[12px] text-[#64748B]">
            启动 Claude / Cursor / DeepSeek / Ollama / Gemini 或 AI Docker 容器后将自动实时呈现；也可将客户端 Base URL 指向{" "}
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
            查看 Providers 路由地址
          </button>
        </div>
      ) : (
        <div className="flex flex-col gap-2.5">
          {appGroups.map((app) => {
            const isActive = app.txBytesPerSec > 0 || app.rxBytesPerSec > 0;
            const isRouter = app.primaryVia === "router";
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
            const blockActionKey = primaryBlock
              ? `blockWholePipeline:${primaryBlock.id}`
              : app.pids[0]
                ? `processStop:${app.pids[0]}`
                : "";
            const isBlockBusy =
              blockActionKey !== "" && busyActionKey === blockActionKey;

            const handleQuickFreezeOrBlock = (e: React.MouseEvent) => {
              e.stopPropagation();
              if (primaryBlock) {
                void onControlHop({
                  kind: "blockWholePipeline",
                  targetId: primaryBlock.id,
                  appGroupId: app.id,
                  enable: !primaryBlock.blocked,
                });
              } else if (app.pids[0] !== undefined) {
                void onControlHop({
                  kind: "processStop",
                  targetId: String(app.pids[0]),
                  appGroupId: app.id,
                  enable: !app.anyStopped,
                });
              }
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
                    : app.anyStopped || pipelineBlocked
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
                          : app.anyStopped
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

                  {app.burstAlert && (
                    <div className="mt-2 flex items-center gap-2 pl-4">
                      <span className="font-mono-tabular inline-flex items-center gap-1 rounded-full bg-red-100 px-2 py-0.5 text-[10.5px] font-bold text-red-700">
                        10s 突发上传 {formatMb(app.burstTxBytes10s)}
                      </span>
                      <button
                        type="button"
                        disabled={isBlockBusy}
                        onClick={handleQuickFreezeOrBlock}
                        className="rounded bg-red-600 px-2 py-0.5 text-[10.5px] font-semibold text-white hover:bg-red-700 disabled:opacity-50"
                      >
                        {pipelineBlocked ? "恢复" : "冻结"}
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
                      disabled={isBlockBusy}
                      onClick={handleQuickFreezeOrBlock}
                      className={`shrink-0 rounded-md px-2 py-1 text-[10.5px] font-semibold transition-colors disabled:opacity-50 ${
                        primaryBlock.blocked
                          ? "border border-emerald-300 bg-emerald-50 text-emerald-700 hover:bg-emerald-100"
                          : "border border-red-200 bg-red-50 text-red-700 hover:bg-red-600 hover:text-white"
                      }`}
                    >
                      {isBlockBusy
                        ? "..."
                        : primaryBlock.blocked
                          ? "恢复"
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
    </div>
  );
};
